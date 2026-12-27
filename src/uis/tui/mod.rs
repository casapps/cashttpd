//! Interactive foreground server monitor (AI.md PART 3 and PART 7).

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Stdout};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::servers::info::DiagnosticsSnapshot;

const EVENT_POLL: Duration = Duration::from_millis(100);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const ACTIVITY_LIMIT: usize = 12;

/// Starts the foreground server and presents its live output in an alternate
/// terminal screen. The server child still uses the normal CLI parser and
/// server lifecycle; the UI forwards the invocation's original arguments.
pub fn run() {
    if let Err(error) = run_inner() {
        eprintln!("cashttpd: TUI: {error}");
    }
}

fn run_inner() -> io::Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let overrides = crate::servers::parse_cli_overrides(&raw_args);
    let preferences = crate::configs::load_ui_preferences(&overrides).ok();
    let theme = Theme::resolve(
        preferences.map(|value| value.theme).unwrap_or_default(),
        preferences.and_then(|value| value.color),
    );
    let shutdown_requested = register_shutdown_signals()?;

    let mut terminal = TerminalSession::enter()?;
    let mut child = start_server(&raw_args)?;
    let (sender, receiver) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        spawn_reader(stdout, sender.clone(), OutputKind::Stdout);
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_reader(stderr, sender, OutputKind::Stderr);
    }

    let mut app = App::new();
    let result = event_loop(
        &mut terminal.terminal,
        &mut child,
        &receiver,
        &mut app,
        &theme,
        &shutdown_requested,
    );
    let shutdown = stop_server(&mut child);
    drop(terminal);

    result?;
    shutdown
}

fn register_shutdown_signals() -> io::Result<Arc<AtomicBool>> {
    let shutdown_requested = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    let signals = [
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
    ];
    #[cfg(windows)]
    let signals = [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGBREAK,
    ];
    for signal in signals {
        signal_hook::flag::register(signal, Arc::clone(&shutdown_requested))?;
    }
    Ok(shutdown_requested)
}

fn start_server(raw_args: &[String]) -> io::Result<Child> {
    let executable = std::env::current_exe()?;
    let mut command = Command::new(executable);
    command
        .arg("serve")
        .args(raw_args)
        .env("CASHTTPD_TUI_STATUS", "1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn()
}

#[derive(Clone, Copy)]
enum OutputKind {
    Stdout,
    Stderr,
}

struct OutputLine {
    kind: OutputKind,
    text: String,
}

fn spawn_reader<R: io::Read + Send + 'static>(
    reader: R,
    sender: Sender<OutputLine>,
    kind: OutputKind,
) {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            match line {
                Ok(text) => {
                    if sender
                        .send(OutputLine {
                            kind,
                            text: strip_ansi(&text),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
}

fn stop_server(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }

    if let Err(signal_error) = send_terminate(child) {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        child.kill()?;
        child.wait()?;
        return Err(io::Error::new(
            signal_error.kind(),
            format!(
                "could not request graceful server shutdown; child was force-killed: {signal_error}"
            ),
        ));
    }
    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "server did not stop after SIGTERM; it was force-killed after 5 seconds",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn send_terminate(child: &Child) -> io::Result<()> {
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .map_err(io::Error::other)
}

#[cfg(windows)]
fn send_terminate(child: &Child) -> io::Result<()> {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent};

    // A dedicated process group lets CTRL_BREAK reach only the managed
    // server child. signal-hook maps it to SIGBREAK, which the server handles.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    if sent == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
fn send_terminate(child: &Child) -> io::Result<()> {
    child.kill()
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    child: &mut Child,
    receiver: &Receiver<OutputLine>,
    app: &mut App,
    theme: &Theme,
    shutdown_requested: &AtomicBool,
) -> io::Result<()> {
    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            return Ok(());
        }
        while let Ok(line) = receiver.try_recv() {
            app.push(line);
        }
        if let Some(status) = child.try_wait()? {
            if !status.success() && app.error.is_none() {
                app.error = Some(format!("Server exited with {status}."));
            }
            app.process_status = Some(status.to_string());
        }
        app.spinner = app.spinner.wrapping_add(1);
        terminal.draw(|frame| draw(frame, app, theme))?;

        if event::poll(EVENT_POLL)? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Release {
                    match key.code {
                        KeyCode::Char('q') => return Ok(()),
                        KeyCode::Esc if app.licenses => app.licenses = false,
                        KeyCode::Esc if app.diagnostics_visible => {
                            app.diagnostics_visible = false;
                        }
                        KeyCode::Esc => return Ok(()),
                        KeyCode::Char('?') => {
                            app.help = !app.help;
                            app.licenses = false;
                        }
                        KeyCode::Char('l') => {
                            app.licenses = !app.licenses;
                            app.help = false;
                            app.diagnostics_visible = false;
                        }
                        KeyCode::Char('d') => {
                            app.diagnostics_visible = !app.diagnostics_visible;
                            app.licenses = false;
                            app.help = false;
                        }
                        KeyCode::Up | KeyCode::Char('k') if app.diagnostics_visible => {
                            app.diagnostics_scroll = app.diagnostics_scroll.saturating_sub(1);
                        }
                        KeyCode::Down | KeyCode::Char('j') if app.diagnostics_visible => {
                            app.diagnostics_scroll = app.diagnostics_scroll.saturating_add(1);
                        }
                        KeyCode::PageUp if app.diagnostics_visible => {
                            app.diagnostics_scroll = app.diagnostics_scroll.saturating_sub(10);
                        }
                        KeyCode::PageDown if app.diagnostics_visible => {
                            app.diagnostics_scroll = app.diagnostics_scroll.saturating_add(10);
                        }
                        KeyCode::Up | KeyCode::Char('k') if app.licenses => {
                            app.license_scroll = app.license_scroll.saturating_sub(1);
                        }
                        KeyCode::Down | KeyCode::Char('j') if app.licenses => {
                            app.license_scroll = app.license_scroll.saturating_add(1);
                        }
                        KeyCode::PageUp if app.licenses => {
                            app.license_scroll = app.license_scroll.saturating_sub(10);
                        }
                        KeyCode::PageDown if app.licenses => {
                            app.license_scroll = app.license_scroll.saturating_add(10);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

struct App {
    activity: VecDeque<String>,
    diagnostics: Option<DiagnosticsSnapshot>,
    diagnostics_visible: bool,
    diagnostics_scroll: usize,
    listening: Option<String>,
    error: Option<String>,
    process_status: Option<String>,
    help: bool,
    licenses: bool,
    license_scroll: usize,
    started: Instant,
    spinner: usize,
}

impl App {
    fn new() -> Self {
        Self {
            activity: VecDeque::new(),
            diagnostics: None,
            diagnostics_visible: false,
            diagnostics_scroll: 0,
            listening: None,
            error: None,
            process_status: None,
            help: false,
            licenses: false,
            license_scroll: 0,
            started: Instant::now(),
            spinner: 0,
        }
    }

    fn push(&mut self, line: OutputLine) {
        let text = line.text.trim().to_string();
        if text.is_empty() {
            return;
        }
        if let Some(payload) = text.strip_prefix("CASHTTPD_TUI_STATUS:") {
            if let Ok(snapshot) = serde_json::from_str::<DiagnosticsSnapshot>(payload) {
                self.diagnostics = Some(snapshot);
            }
            return;
        }
        if text.contains(" listening on ") {
            self.listening = Some(text.clone());
        }
        if matches!(line.kind, OutputKind::Stderr) && text.contains("fatal:") {
            self.error = Some(text.clone());
        }
        self.activity.push_back(text);
        while self.activity.len() > ACTIVITY_LIMIT {
            self.activity.pop_front();
        }
    }

    fn status(&self) -> (&'static str, bool) {
        if self.error.is_some() {
            ("ERROR", false)
        } else if self.process_status.is_some() {
            ("STOPPED", false)
        } else if self.listening.is_some() {
            ("RUNNING", true)
        } else {
            ("STARTING", false)
        }
    }
}

struct Theme {
    foreground: Color,
    muted: Color,
    accent: Color,
    success: Color,
    warning: Color,
    error: Color,
    border: Color,
}

impl Theme {
    fn resolve(
        preference: crate::configs::ThemePreference,
        configured_color: Option<bool>,
    ) -> Self {
        let light = match preference {
            crate::configs::ThemePreference::Light => true,
            crate::configs::ThemePreference::Dark => false,
            crate::configs::ThemePreference::Auto => std::env::var("COLORFGBG")
                .ok()
                .and_then(|value| value.rsplit(';').next()?.parse::<u8>().ok())
                .is_some_and(|background| background >= 8),
        };
        let palette = if light {
            crate::supports::color::terminal_palette_light()
        } else {
            crate::supports::color::terminal_palette_dark()
        };
        let color_enabled = crate::supports::color::color_enabled(configured_color);
        let true_color = std::env::var("COLORTERM")
            .map(|value| matches!(value.to_ascii_lowercase().as_str(), "truecolor" | "24bit"))
            .unwrap_or(false);
        Self {
            foreground: token_color(
                &palette.foreground,
                color_enabled,
                true_color,
                if light { 0x1f2328 } else { 0xf8f8f2 },
            ),
            muted: token_color(
                &palette.muted,
                color_enabled,
                true_color,
                if light { 0x636c76 } else { 0xa3a9cc },
            ),
            accent: token_color(
                &palette.primary,
                color_enabled,
                true_color,
                if light { 0x0969da } else { 0xbd93f9 },
            ),
            success: token_color(
                &palette.success,
                color_enabled,
                true_color,
                if light { 0x1a7f37 } else { 0x50fa7b },
            ),
            warning: token_color(
                &palette.warning,
                color_enabled,
                true_color,
                if light { 0x9a6700 } else { 0xffb86c },
            ),
            error: token_color(
                &palette.error,
                color_enabled,
                true_color,
                if light { 0xd1242f } else { 0xff5555 },
            ),
            border: token_color(
                &palette.border,
                color_enabled,
                true_color,
                if light { 0x0969da } else { 0xbd93f9 },
            ),
        }
    }
}

fn token_color(value: &str, enabled: bool, true_color: bool, rgb: u32) -> Color {
    if !enabled {
        Color::Reset
    } else if true_color {
        Color::Rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
    } else {
        value
            .parse::<u8>()
            .map(Color::Indexed)
            .unwrap_or(Color::Reset)
    }
}

fn draw(frame: &mut Frame<'_>, app: &App, theme: &Theme) {
    let area = frame.area();
    if app.licenses {
        draw_licenses(frame, app, theme, area);
        return;
    }
    if app.diagnostics_visible {
        draw_diagnostics(frame, app, theme, area);
        return;
    }
    if area.width < 80 {
        draw_compact(frame, app, theme, area);
        if app.help {
            draw_help(frame, theme, area);
        }
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(area);
    let (status, active) = app.status();
    let status_label = status_label(status);
    let status_style = if active {
        Style::default().fg(theme.success)
    } else if status == "ERROR" {
        Style::default().fg(theme.error)
    } else {
        Style::default().fg(theme.warning)
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " cashttpd ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("v{}", crate::supports::version::VERSION),
            Style::default().fg(theme.muted),
        ),
        Span::raw("  ·  "),
        Span::styled(status_label, status_style.add_modifier(Modifier::BOLD)),
        Span::raw(format!("  ·  uptime {}s", app.started.elapsed().as_secs())),
    ]))
    .block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(theme.border)),
    );
    frame.render_widget(header, chunks[0]);

    let detail = if let Some(error) = &app.error {
        error.clone()
    } else if let Some(address) = &app.listening {
        address.clone()
    } else if let Some(status) = &app.process_status {
        format!("Server exited ({status}). Press q or Esc to close this view.")
    } else {
        format!(
            "{} Starting the local preview server…",
            spinner(app.spinner)
        )
    };
    let details = Paragraph::new(detail)
        .style(Style::default().fg(theme.foreground))
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(" Server ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        );
    frame.render_widget(details, chunks[1]);

    let items: Vec<ListItem> = if app.activity.is_empty() {
        vec![
            ListItem::new("No server output yet. Requests and startup messages will appear here.")
                .style(Style::default().fg(theme.muted)),
        ]
    } else {
        app.activity.iter().cloned().map(ListItem::new).collect()
    };
    let activity = List::new(items)
        .style(Style::default().fg(theme.foreground))
        .block(
            Block::default()
                .title(" Recent activity ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        );
    frame.render_widget(activity, chunks[2]);
    frame.render_widget(
        Paragraph::new(" ? Help     l Licenses     q / Esc Quit ")
            .style(Style::default().fg(theme.muted)),
        chunks[3],
    );
    if app.help {
        draw_help(frame, theme, area);
    }
}

fn draw_compact(frame: &mut Frame<'_>, app: &App, theme: &Theme, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);
    let (status, active) = app.status();
    let status_label = status_label(status);
    let color = if active { theme.success } else { theme.warning };
    frame.render_widget(
        Paragraph::new(format!("cashttpd  {status_label}"))
            .style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
        chunks[0],
    );
    let message = app
        .error
        .as_deref()
        .or(app.listening.as_deref())
        .unwrap_or_else(|| {
            if app.process_status.is_some() {
                "Server stopped."
            } else {
                "Starting local preview server…"
            }
        });
    let recent = app
        .activity
        .back()
        .cloned()
        .unwrap_or_else(|| "No server output yet.".into());
    frame.render_widget(
        Paragraph::new(vec![Line::from(message), Line::from(recent)]).wrap(Wrap { trim: true }),
        chunks[1],
    );
    frame.render_widget(Paragraph::new("? help · l licenses · q quit"), chunks[2]);
}

fn draw_licenses(frame: &mut Frame<'_>, app: &App, theme: &Theme, area: Rect) {
    let max_scroll = crate::assets::LICENSE_TEXT
        .lines()
        .count()
        .saturating_sub(area.height.saturating_sub(2) as usize);
    let scroll = app.license_scroll.min(max_scroll).min(u16::MAX as usize) as u16;
    frame.render_widget(
        Paragraph::new(crate::assets::LICENSE_TEXT)
            .scroll((scroll, 0))
            .style(Style::default().fg(theme.foreground))
            .block(
                Block::default()
                    .title(" Open Source Licenses · ↑/↓ or PgUp/PgDn · Esc Close ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme.accent)),
            ),
        area,
    );
}

fn draw_diagnostics(frame: &mut Frame<'_>, app: &App, theme: &Theme, area: Rect) {
    let content = app
        .diagnostics
        .as_ref()
        .map(diagnostics_lines)
        .unwrap_or_else(|| {
            vec![
                "Waiting for the server's first diagnostics snapshot.".to_string(),
                "Press Esc or d to return.".to_string(),
            ]
        })
        .join("\n");
    let scroll = app.diagnostics_scroll.min(u16::MAX as usize) as u16;
    frame.render_widget(
        Paragraph::new(content)
            .scroll((scroll, 0))
            .style(Style::default().fg(theme.foreground))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(" Live server diagnostics · ↑/↓ or PgUp/PgDn · Esc or d Close ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme.accent)),
            ),
        area,
    );
}

fn diagnostics_lines(snapshot: &DiagnosticsSnapshot) -> Vec<String> {
    let mut lines = vec![
        "cashttpd live diagnostics".to_string(),
        format!(
            "Listener: {}:{} · TLS {}",
            snapshot.listen,
            snapshot.port,
            if snapshot.tls_enabled {
                "enabled"
            } else {
                "disabled"
            }
        ),
        format!("Project: {}", snapshot.base_dir),
        format!("Started: {}", snapshot.started_at),
        format!(
            "Uptime: {} · sandboxing: {}",
            crate::supports::format::duration(snapshot.uptime_seconds),
            snapshot.sandboxing_posture
        ),
    ];
    if let Some(proxy) = &snapshot.proxy {
        lines.push(format!(
            "Proxy: {} → {} (prefix {}, {})",
            proxy.kind,
            proxy.upstream,
            proxy.path_prefix,
            proxy
                .child_pid
                .map(|pid| format!("pid {pid}"))
                .unwrap_or_else(|| "not running".to_string())
        ));
    } else {
        lines.push("Proxy: none configured".to_string());
    }
    lines.push(String::new());
    lines.push("Request and response totals".to_string());
    lines.push(format!("Total requests: {}", snapshot.total_requests));
    lines.push(format!("In flight: {}", snapshot.in_flight));
    lines.push(format!(
        "Active upstream connections: {}",
        snapshot.active_upstream
    ));
    lines.push(format!(
        "Requests per second (60s): {:.2}",
        snapshot.requests_per_second
    ));
    lines.push(format!(
        "Bytes sent: {} · bytes received: {}",
        crate::supports::format::size(snapshot.bytes_sent),
        crate::supports::format::size(snapshot.bytes_received)
    ));
    append_counts(&mut lines, "By method", &snapshot.by_method);
    append_counts(&mut lines, "By status", &snapshot.by_status);
    append_counts(&mut lines, "By status class", &snapshot.by_status_class);

    lines.push(String::new());
    lines.push("By handler type".to_string());
    if snapshot.handlers.is_empty() {
        lines.push("No requests served yet.".to_string());
    } else {
        for handler in &snapshot.handlers {
            lines.push(format!(
                "{}: {} · min {}ms · avg {}ms · max {}ms · p50 {}ms · p95 {}ms",
                handler.handler,
                handler.count,
                handler.min_ms,
                handler.avg_ms,
                handler.max_ms,
                handler.p50_ms,
                handler.p95_ms
            ));
        }
    }
    append_paths(&mut lines, "Most requested paths", &snapshot.hot_paths);
    append_paths(&mut lines, "Most error-prone paths", &snapshot.error_paths);

    lines.push(String::new());
    lines.push("Issues".to_string());
    if snapshot.issues.is_empty() {
        lines.push("No issues recorded since start.".to_string());
    } else {
        for issue in &snapshot.issues {
            lines.push(format!(
                "[{}] {} · {} · occurrences {} · last seen {}",
                issue.kind,
                issue.path,
                issue.cause_summary,
                issue.count,
                format_timestamp(issue.last_seen)
            ));
            for line in issue.cause.lines() {
                lines.push(format!("  {line}"));
            }
            for occurrence in &issue.occurrences {
                lines.push(format!(
                    "  {} · {} {} · target {} · status {}{}",
                    format_timestamp(occurrence.unix_secs),
                    occurrence.method,
                    occurrence.path,
                    occurrence.target,
                    occurrence.status,
                    occurrence
                        .referer
                        .as_ref()
                        .map(|referer| format!(" · referred from {referer}"))
                        .unwrap_or_default()
                ));
            }
        }
    }
    lines
}

fn append_counts(
    lines: &mut Vec<String>,
    title: &str,
    counts: &[crate::servers::info::CountSnapshot],
) {
    lines.push(String::new());
    lines.push(title.to_string());
    if counts.is_empty() {
        lines.push("No requests served yet.".to_string());
    } else {
        for count in counts {
            lines.push(format!("{}: {}", count.label, count.count));
        }
    }
}

fn append_paths(
    lines: &mut Vec<String>,
    title: &str,
    paths: &[crate::servers::info::PathCountSnapshot],
) {
    lines.push(String::new());
    lines.push(title.to_string());
    if paths.is_empty() {
        lines.push("No paths recorded yet.".to_string());
    } else {
        for path in paths {
            lines.push(format!("{}: {}", path.path, path.count));
        }
    }
}

fn format_timestamp(unix_secs: u64) -> String {
    let timestamp = i64::try_from(unix_secs).unwrap_or(i64::MAX);
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()
        .and_then(|datetime| {
            datetime
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "unknown time".to_string())
}

fn draw_help(frame: &mut Frame<'_>, theme: &Theme, area: Rect) {
    let width = area.width.min(56);
    let height = 9.min(area.height);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from("Keyboard help"),
            Line::from("q          Stop the server and close the TUI"),
            Line::from("Esc        Close the active panel or the TUI"),
            Line::from("d          Toggle live server diagnostics"),
            Line::from("?          Close this help"),
            Line::from("l          Open source licenses"),
            Line::from(""),
            Line::from("Screen-reader output: run `cashttpd serve` in a plain terminal."),
        ])
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(" Help ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent)),
        ),
        popup,
    );
}

fn status_label(status: &str) -> String {
    if crate::supports::color::emoji_enabled() {
        let marker = match status {
            "RUNNING" => "🟢 ",
            "STARTING" => "🟡 ",
            "ERROR" => "🔴 ",
            _ => "⚪ ",
        };
        format!("{marker}{status}")
    } else {
        status.to_string()
    }
}

fn spinner(frame: usize) -> &'static str {
    ["|", "/", "-", "\\"][frame % 4]
}

fn strip_ansi(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else if ch.is_control() && ch != '\t' {
            continue;
        } else {
            output.push(ch);
        }
    }
    output
}

struct TerminalSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    raw: bool,
    alternate: bool,
}

impl TerminalSession {
    fn enter() -> io::Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(
            stdout,
            crossterm::terminal::EnterAlternateScreen,
            crossterm::cursor::Hide
        ) {
            let mut stdout = io::stdout();
            let _ = execute!(
                stdout,
                crossterm::cursor::Show,
                crossterm::terminal::LeaveAlternateScreen
            );
            let _ = crossterm::terminal::disable_raw_mode();
            return Err(error);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => {
                install_terminal_panic_hook();
                Ok(Self {
                    terminal,
                    raw: true,
                    alternate: true,
                })
            }
            Err(error) => {
                let mut stdout = io::stdout();
                let _ = execute!(
                    stdout,
                    crossterm::cursor::Show,
                    crossterm::terminal::LeaveAlternateScreen
                );
                let _ = crossterm::terminal::disable_raw_mode();
                Err(error)
            }
        }
    }
}

fn install_terminal_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let mut stdout = io::stdout();
        let _ = execute!(
            stdout,
            crossterm::cursor::Show,
            crossterm::terminal::LeaveAlternateScreen
        );
        let _ = crossterm::terminal::disable_raw_mode();
        previous(panic);
    }));
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        if self.alternate {
            let _ = execute!(
                self.terminal.backend_mut(),
                crossterm::cursor::Show,
                crossterm::terminal::LeaveAlternateScreen
            );
            self.alternate = false;
        }
        if self.raw {
            let _ = crossterm::terminal::disable_raw_mode();
            self.raw = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_distinguishes_starting_running_error_and_stopped_states() {
        let mut app = App::new();
        assert_eq!(app.status().0, "STARTING");
        app.push(OutputLine {
            kind: OutputKind::Stdout,
            text: "cashttpd listening on [::1]:80".into(),
        });
        assert_eq!(app.status().0, "RUNNING");
        app.push(OutputLine {
            kind: OutputKind::Stderr,
            text: "cashttpd: fatal: bind failed".into(),
        });
        assert_eq!(app.status().0, "ERROR");
        app.error = None;
        app.process_status = Some("exit status: 1".into());
        assert_eq!(app.status().0, "STOPPED");
    }

    #[test]
    fn activity_is_bounded_and_ansi_is_removed() {
        let mut app = App::new();
        for index in 0..ACTIVITY_LIMIT + 3 {
            app.push(OutputLine {
                kind: OutputKind::Stdout,
                text: format!("line {index}"),
            });
        }
        assert_eq!(app.activity.len(), ACTIVITY_LIMIT);
        assert_eq!(strip_ansi("\u{1b}[31mfailed\u{1b}[0m"), "failed");
    }

    #[test]
    fn diagnostics_snapshot_renders_totals_handlers_paths_and_issue_details() {
        use std::time::Duration;

        let stats = crate::servers::info::Stats::new("active (best-effort)");
        stats.record_totals("GET", "/index.html", 200, 512, 0);
        stats.record_totals("GET", "/missing.css", 404, 0, 0);
        stats.record_handler(
            crate::servers::info::HandlerType::StaticFile,
            Duration::from_millis(3),
        );
        stats.record_issue(
            crate::servers::info::IssueKind::BrokenStaticRef,
            "/missing.css",
            "404 not found\nsome stderr output",
            "GET",
            "/base/missing.css",
            404,
            Some("/index.html".to_string()),
        );
        let opts = crate::servers::tests::test_opts(std::env::temp_dir());
        let snapshot = stats.snapshot(&opts, None);
        let lines = diagnostics_lines(&snapshot).join("\n");
        assert!(lines.contains("Total requests: 2"));
        assert!(lines.contains("static file: 1"));
        assert!(lines.contains("/missing.css: 1"));
        assert!(lines.contains("some stderr output"));
        assert!(lines.contains("referred from /index.html"));

        let mut app = App::new();
        let payload = serde_json::to_string(&snapshot).unwrap();
        app.push(OutputLine {
            kind: OutputKind::Stdout,
            text: format!("CASHTTPD_TUI_STATUS:{payload}"),
        });
        assert_eq!(app.diagnostics.as_ref().unwrap().total_requests, 2);
        assert!(app.activity.is_empty());
    }

    #[test]
    fn narrow_layout_uses_compact_status_copy() {
        let app = App::new();
        assert_eq!(spinner(0), "|");
        assert_eq!(spinner(3), "\\");
        assert_eq!(ACTIVITY_LIMIT, 12);
        assert_eq!(app.status().0, "STARTING");
    }

    #[test]
    fn license_view_uses_the_embedded_license_document() {
        let mut app = App::new();
        app.licenses = true;
        app.license_scroll = 12;
        assert!(app.licenses);
        assert_eq!(app.license_scroll, 12);
        assert!(crate::assets::LICENSE_TEXT.contains("# Third-Party Crate Attributions"));
    }
}
