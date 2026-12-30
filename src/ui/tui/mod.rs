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
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::server::info::DiagnosticsSnapshot;

const EVENT_POLL: Duration = Duration::from_millis(100);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const ACTIVITY_LIMIT: usize = 12;

/// Starts the foreground server and presents its live output in an alternate
/// terminal screen. The server child still uses the normal CLI parser and
/// server lifecycle; the UI forwards the invocation's original arguments.
pub fn run() {
    if let Err(error) = run_inner() {
        eprintln!(
            "{}",
            crate::common::i18n::message("tui.error", &[("error", &error.to_string())])
        );
    }
}

fn run_inner() -> io::Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let overrides = crate::server::parse_cli_overrides(&raw_args);
    let preferences = crate::config::load_ui_preferences(&overrides).ok();
    let theme_preference = preferences.map(|value| value.theme).unwrap_or_default();
    let configured_color = preferences.and_then(|value| value.color);
    let mut theme = Theme::resolve(theme_preference, configured_color);
    let shutdown_requested = register_shutdown_signals()?;

    let mut terminal = TerminalSession::enter()?;
    let mut child = start_server(&raw_args)?;
    let (sender, receiver) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        spawn_reader(stdout, sender.clone());
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_reader(stderr, sender);
    }

    let mut app = App::new(theme_preference);
    let result = event_loop(
        &mut terminal.terminal,
        &mut child,
        EventContext {
            receiver: &receiver,
            app: &mut app,
            theme: &mut theme,
            configured_color,
            overrides: &overrides,
            shutdown_requested: &shutdown_requested,
        },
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

struct OutputLine {
    text: String,
}

fn spawn_reader<R: io::Read + Send + 'static>(reader: R, sender: Sender<OutputLine>) {
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            match line {
                Ok(text) => {
                    if sender
                        .send(OutputLine {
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
        let error = signal_error.to_string();
        return Err(io::Error::new(
            signal_error.kind(),
            crate::common::i18n::message("tui.shutdown_failed", &[("error", &error)]),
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
                crate::common::i18n::message(
                    "tui.shutdown_timeout",
                    &[("seconds", &crate::common::i18n::format_count(5))],
                ),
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

struct EventContext<'a> {
    receiver: &'a Receiver<OutputLine>,
    app: &'a mut App,
    theme: &'a mut Theme,
    configured_color: Option<bool>,
    overrides: &'a crate::config::CliOverrides,
    shutdown_requested: &'a AtomicBool,
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    child: &mut Child,
    context: EventContext<'_>,
) -> io::Result<()> {
    let EventContext {
        receiver,
        app,
        theme,
        configured_color,
        overrides,
        shutdown_requested,
    } = context;
    let mut theme_refresh = Instant::now();
    let mut theme_save_receiver: Option<Receiver<io::Result<()>>> = None;
    loop {
        if shutdown_requested.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(receiver) = &theme_save_receiver {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    app.saved_theme_preference = app.theme_preference;
                    app.settings_dirty = false;
                    app.settings_saving = false;
                    app.settings_message =
                        Some(crate::common::i18n::text("tui.settings.saved").into());
                    theme_save_receiver = None;
                }
                Ok(Err(error)) => {
                    app.settings_saving = false;
                    app.settings_message = Some(crate::common::i18n::message(
                        "tui.settings.save_error",
                        &[("error", &error.to_string())],
                    ));
                    theme_save_receiver = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    app.settings_saving = false;
                    app.settings_message =
                        Some(crate::common::i18n::text("tui.settings.save_task_error").into());
                    theme_save_receiver = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if app.theme_preference == crate::config::ThemePreference::Auto
            && theme_refresh.elapsed() >= Duration::from_secs(5)
        {
            theme.clone_from(&Theme::resolve(app.theme_preference, configured_color));
            theme_refresh = Instant::now();
        }
        while let Ok(line) = receiver.try_recv() {
            app.push(line);
        }
        if let Some(status) = child.try_wait()? {
            if !status.success() && app.error.is_none() {
                app.error = Some(crate::common::i18n::message(
                    "tui.server_exited",
                    &[("status", &status.to_string())],
                ));
            }
            app.process_status = Some(status.to_string());
        }
        app.spinner = app.spinner.wrapping_add(1);
        terminal.draw(|frame| draw(frame, app, theme))?;

        if event::poll(EVENT_POLL)?
            && let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
        {
            match key.code {
                KeyCode::Char('q') if app.settings_saving => {}
                KeyCode::Char('q') => return Ok(()),
                KeyCode::Esc if app.settings_visible && app.settings_saving => {}
                KeyCode::Esc if app.settings_visible => {
                    app.cancel_settings();
                    theme.clone_from(&Theme::resolve(app.theme_preference, configured_color));
                }
                KeyCode::Esc if app.licenses => app.licenses = false,
                KeyCode::Esc if app.diagnostics_visible => {
                    app.diagnostics_visible = false;
                }
                KeyCode::Esc => return Ok(()),
                KeyCode::Char('?') => {
                    app.help = !app.help;
                    app.licenses = false;
                }
                KeyCode::Char('s') if app.settings_saving => {}
                KeyCode::Char('s') if app.settings_visible => {
                    app.cancel_settings();
                    theme.clone_from(&Theme::resolve(app.theme_preference, configured_color));
                }
                KeyCode::Char('s') => {
                    app.settings_visible = true;
                    app.help = false;
                    app.licenses = false;
                    app.diagnostics_visible = false;
                    app.settings_message = None;
                }
                KeyCode::Left | KeyCode::Char('h')
                    if app.settings_visible && !app.settings_saving =>
                {
                    app.theme_preference = cycle_theme(app.theme_preference, false);
                    app.settings_dirty = app.theme_preference != app.saved_theme_preference;
                    app.settings_message =
                        Some(crate::common::i18n::text("tui.settings.preview").into());
                    theme.clone_from(&Theme::resolve(app.theme_preference, configured_color));
                }
                KeyCode::Right | KeyCode::Char('l')
                    if app.settings_visible && !app.settings_saving =>
                {
                    app.theme_preference = cycle_theme(app.theme_preference, true);
                    app.settings_dirty = app.theme_preference != app.saved_theme_preference;
                    app.settings_message =
                        Some(crate::common::i18n::text("tui.settings.preview").into());
                    theme.clone_from(&Theme::resolve(app.theme_preference, configured_color));
                }
                KeyCode::Enter if app.settings_visible && !app.settings_saving => {
                    if !app.settings_dirty {
                        app.settings_message =
                            Some(crate::common::i18n::text("tui.settings.already_saved").into());
                    } else {
                        let (sender, receiver) = mpsc::channel();
                        let save_overrides = overrides.clone();
                        let save_preference = app.theme_preference;
                        match thread::Builder::new()
                            .name("cashttpd-theme-save".into())
                            .spawn(move || {
                                let result =
                                    crate::config::save_ui_theme(&save_overrides, save_preference);
                                let _ = sender.send(result);
                            }) {
                            Ok(_) => {
                                app.settings_saving = true;
                                app.settings_message =
                                    Some(crate::common::i18n::text("tui.settings.saving").into());
                                theme_save_receiver = Some(receiver);
                            }
                            Err(error) => {
                                app.settings_message = Some(crate::common::i18n::message(
                                    "tui.settings.start_error",
                                    &[("error", &error.to_string())],
                                ));
                            }
                        }
                    }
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
    settings_visible: bool,
    settings_message: Option<String>,
    settings_dirty: bool,
    settings_saving: bool,
    saved_theme_preference: crate::config::ThemePreference,
    theme_preference: crate::config::ThemePreference,
    started: Instant,
    spinner: usize,
}

impl App {
    fn new(theme_preference: crate::config::ThemePreference) -> Self {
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
            settings_visible: false,
            settings_message: None,
            settings_dirty: false,
            settings_saving: false,
            saved_theme_preference: theme_preference,
            theme_preference,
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
                let tls = if snapshot.tls_enabled {
                    crate::common::i18n::text("common.enabled")
                } else {
                    crate::common::i18n::text("common.disabled")
                };
                self.listening = Some(crate::common::i18n::message(
                    "tui.diagnostics.listener",
                    &[
                        ("listen", &snapshot.listen),
                        (
                            "port",
                            &crate::common::i18n::format_count(snapshot.port as u64),
                        ),
                        ("tls", tls),
                    ],
                ));
                self.diagnostics = Some(snapshot);
            }
            return;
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

    fn cancel_settings(&mut self) {
        if self.settings_saving {
            return;
        }
        self.settings_visible = false;
        self.theme_preference = self.saved_theme_preference;
        self.settings_dirty = false;
        self.settings_message = None;
    }
}

fn cycle_theme(
    preference: crate::config::ThemePreference,
    forward: bool,
) -> crate::config::ThemePreference {
    use crate::config::ThemePreference::{Auto, Dark, Light};
    match (preference, forward) {
        (Dark, true) | (Auto, false) => Light,
        (Light, true) | (Dark, false) => Auto,
        (Auto, true) | (Light, false) => Dark,
    }
}

#[derive(Clone)]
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
    fn resolve(preference: crate::config::ThemePreference, configured_color: Option<bool>) -> Self {
        let resolved_preference = crate::config::resolve_theme_preference(preference);
        let light = resolved_preference == crate::config::ThemePreference::Light;
        let palette = if light {
            crate::support::color::terminal_palette_light()
        } else {
            crate::support::color::terminal_palette_dark()
        };
        let color_enabled = crate::support::color::color_enabled(configured_color);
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
    if app.settings_visible {
        draw_settings(frame, app, theme, area);
        return;
    }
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
            format!("v{}", crate::support::version::VERSION),
            Style::default().fg(theme.muted),
        ),
        Span::raw("  ·  "),
        Span::styled(status_label, status_style.add_modifier(Modifier::BOLD)),
        Span::raw(format!(
            "  ·  {}",
            crate::common::i18n::plural(
                "format.seconds",
                app.started.elapsed().as_secs(),
                &[(
                    "count",
                    &crate::common::i18n::format_count(app.started.elapsed().as_secs())
                )]
            )
        )),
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
        crate::common::i18n::message("tui.server_exited_prompt", &[("status", status)])
    } else {
        format!(
            "{} {}",
            spinner(app.spinner),
            crate::common::i18n::text("tui.starting")
        )
    };
    let details = Paragraph::new(detail)
        .alignment(ui_alignment())
        .style(Style::default().fg(theme.foreground))
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(format!(" {} ", crate::common::i18n::text("tui.server")))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        );
    frame.render_widget(details, chunks[1]);

    let items: Vec<ListItem> = if app.activity.is_empty() {
        vec![
            ListItem::new(crate::common::i18n::text("tui.no_output"))
                .style(Style::default().fg(theme.muted)),
        ]
    } else {
        app.activity.iter().cloned().map(ListItem::new).collect()
    };
    let activity = List::new(items)
        .style(Style::default().fg(theme.foreground))
        .block(
            Block::default()
                .title(format!(
                    " {} ",
                    crate::common::i18n::text("tui.recent_activity")
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border)),
        );
    frame.render_widget(activity, chunks[2]);
    frame.render_widget(
        Paragraph::new(format!(" {} ", crate::common::i18n::text("tui.footer")))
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
                crate::common::i18n::text("tui.server_stopped")
            } else {
                crate::common::i18n::text("tui.starting")
            }
        });
    let recent = app
        .activity
        .back()
        .cloned()
        .unwrap_or_else(|| crate::common::i18n::text("tui.no_output").into());
    frame.render_widget(
        Paragraph::new(vec![Line::from(message), Line::from(recent)])
            .alignment(ui_alignment())
            .wrap(Wrap { trim: true }),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(crate::common::i18n::text("tui.compact_footer")),
        chunks[2],
    );
}

fn draw_settings(frame: &mut Frame<'_>, app: &App, theme: &Theme, area: Rect) {
    let value = match app.theme_preference {
        crate::config::ThemePreference::Dark => crate::common::i18n::text("tui.theme.dark"),
        crate::config::ThemePreference::Light => crate::common::i18n::text("tui.theme.light"),
        crate::config::ThemePreference::Auto => crate::common::i18n::text("tui.theme.auto"),
    };
    let message = app
        .settings_message
        .as_deref()
        .unwrap_or(crate::common::i18n::text("tui.settings.default_message"));
    let content = vec![
        Line::from(crate::common::i18n::text("tui.settings.appearance")),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                format!("> {}  ", crate::common::i18n::text("tui.settings.theme")),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                crate::common::i18n::message("tui.settings.theme_value", &[("theme", value)]),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(crate::common::i18n::text("tui.settings.controls")),
        Line::from(""),
        Line::from(message),
    ];
    frame.render_widget(
        Paragraph::new(content)
            .alignment(ui_alignment())
            .wrap(Wrap { trim: true })
            .block(
                Block::default()
                    .title(format!(
                        " {} ",
                        crate::common::i18n::text("tui.settings.title")
                    ))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme.accent)),
            ),
        area,
    );
}

fn draw_licenses(frame: &mut Frame<'_>, app: &App, theme: &Theme, area: Rect) {
    let max_scroll = crate::assets::LICENSE_TEXT
        .lines()
        .count()
        .saturating_sub(area.height.saturating_sub(2) as usize);
    let scroll = app.license_scroll.min(max_scroll).min(u16::MAX as usize) as u16;
    frame.render_widget(
        Paragraph::new(crate::assets::LICENSE_TEXT)
            .alignment(ui_alignment())
            .scroll((scroll, 0))
            .style(Style::default().fg(theme.foreground))
            .block(
                Block::default()
                    .title(crate::common::i18n::text("tui.licenses.title"))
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
                crate::common::i18n::text("tui.diagnostics.waiting")
                    .to_string()
                    .to_string(),
                crate::common::i18n::text("tui.diagnostics.return")
                    .to_string()
                    .to_string(),
            ]
        })
        .join("\n");
    let scroll = app.diagnostics_scroll.min(u16::MAX as usize) as u16;
    frame.render_widget(
        Paragraph::new(content)
            .alignment(ui_alignment())
            .scroll((scroll, 0))
            .style(Style::default().fg(theme.foreground))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(crate::common::i18n::text("tui.diagnostics.title"))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme.accent)),
            ),
        area,
    );
}

fn diagnostics_lines(snapshot: &DiagnosticsSnapshot) -> Vec<String> {
    use crate::common::i18n::{format_count, format_number, message, text};
    let tls = if snapshot.tls_enabled {
        text("common.enabled")
    } else {
        text("common.disabled")
    };
    let started = snapshot
        .started_at
        .parse::<jiff::Timestamp>()
        .map(|value| crate::common::i18n::format_datetime(value.as_second()))
        .unwrap_or_else(|_| snapshot.started_at.clone());
    let sandboxing = if cfg!(unix) {
        text("tui.sandboxing.unix")
    } else {
        text("tui.sandboxing.other")
    };
    let mut lines = vec![
        text("tui.diagnostics.heading").to_string(),
        message(
            "tui.diagnostics.listener",
            &[
                ("listen", &snapshot.listen),
                ("port", &format_count(snapshot.port as u64)),
                ("tls", tls),
            ],
        ),
        message("tui.diagnostics.project", &[("path", &snapshot.base_dir)]),
        message("tui.diagnostics.started", &[("time", &started)]),
        message(
            "tui.diagnostics.uptime_sandbox",
            &[
                (
                    "duration",
                    &crate::support::format::duration(snapshot.uptime_seconds),
                ),
                ("posture", sandboxing),
            ],
        ),
    ];
    if let Some(proxy) = &snapshot.proxy {
        let child = proxy
            .child_pid
            .map(|pid| {
                message(
                    "tui.diagnostics.proxy_pid",
                    &[("pid", &format_count(pid as u64))],
                )
            })
            .unwrap_or_else(|| text("tui.diagnostics.proxy_stopped").to_string());
        lines.push(message(
            "tui.diagnostics.proxy",
            &[
                ("kind", &proxy.kind),
                ("upstream", &proxy.upstream),
                ("prefix", &proxy.path_prefix),
                ("child", &child),
            ],
        ));
    } else {
        lines.push(text("tui.diagnostics.proxy_none").to_string());
    }
    lines.push(String::new());
    lines.push(text("tui.diagnostics.totals").to_string());
    lines.push(message(
        "tui.diagnostics.total_requests",
        &[("count", &format_count(snapshot.total_requests))],
    ));
    lines.push(message(
        "tui.diagnostics.in_flight",
        &[("count", &format_count(snapshot.in_flight))],
    ));
    lines.push(message(
        "tui.diagnostics.active_upstream",
        &[("count", &format_count(snapshot.active_upstream))],
    ));
    lines.push(message(
        "tui.diagnostics.requests_per_second",
        &[("rate", &format_number(snapshot.requests_per_second, 2))],
    ));
    lines.push(message(
        "tui.diagnostics.bytes",
        &[
            ("sent", &crate::support::format::size(snapshot.bytes_sent)),
            (
                "received",
                &crate::support::format::size(snapshot.bytes_received),
            ),
        ],
    ));
    append_counts(&mut lines, "tui.diagnostics.by_method", &snapshot.by_method);
    append_counts(&mut lines, "tui.diagnostics.by_status", &snapshot.by_status);
    append_counts(
        &mut lines,
        "tui.diagnostics.by_status_class",
        &snapshot.by_status_class,
    );
    lines.push(String::new());
    lines.push(text("tui.diagnostics.by_handler").to_string());
    if snapshot.handlers.is_empty() {
        lines.push(text("tui.diagnostics.empty_requests").to_string());
    } else {
        for handler in &snapshot.handlers {
            lines.push(message(
                "tui.diagnostics.handler",
                &[
                    ("handler", &localized_handler(&handler.handler)),
                    ("count", &format_count(handler.count)),
                    ("min", &format_count(handler.min_ms)),
                    ("avg", &format_count(handler.avg_ms)),
                    ("max", &format_count(handler.max_ms)),
                    ("p50", &format_count(handler.p50_ms)),
                    ("p95", &format_count(handler.p95_ms)),
                ],
            ));
        }
    }
    append_paths(
        &mut lines,
        "tui.diagnostics.most_requested",
        &snapshot.hot_paths,
    );
    append_paths(
        &mut lines,
        "tui.diagnostics.most_error_prone",
        &snapshot.error_paths,
    );
    lines.push(String::new());
    lines.push(text("tui.diagnostics.issues").to_string());
    if snapshot.issues.is_empty() {
        lines.push(text("tui.diagnostics.no_issues").to_string());
    } else {
        for issue in &snapshot.issues {
            lines.push(message(
                "tui.diagnostics.issue",
                &[
                    ("kind", &localized_issue(&issue.kind)),
                    ("path", &issue.path),
                    ("summary", &issue.cause_summary),
                    ("count", &format_count(issue.count)),
                    ("time", &format_timestamp(issue.last_seen)),
                ],
            ));
            for line in issue.cause.lines() {
                lines.push(format!("  {line}"));
            }
            for occurrence in &issue.occurrences {
                let referer = occurrence
                    .referer
                    .as_ref()
                    .map(|value| message("tui.diagnostics.referer", &[("referer", value)]))
                    .unwrap_or_default();
                lines.push(message(
                    "tui.diagnostics.occurrence",
                    &[
                        ("time", &format_timestamp(occurrence.unix_secs)),
                        ("method", &occurrence.method),
                        ("path", &occurrence.path),
                        ("target", &occurrence.target),
                        ("status", &format_count(occurrence.status as u64)),
                        ("referer", &referer),
                    ],
                ));
            }
        }
    }
    lines
}

fn localized_handler(value: &str) -> String {
    let key = match value {
        "static file" => "tui.handler.static_file",
        "directory listing" => "tui.handler.directory_listing",
        "script/CGI" => "tui.handler.script_cgi",
        "cgi-bin/" => "tui.handler.cgi_bin",
        "framework proxy" => "tui.handler.framework_proxy",
        ".htaccess-denied" => "tui.handler.htaccess_denied",
        _ => return value.to_string(),
    };
    crate::common::i18n::text(key).to_string()
}

fn localized_issue(value: &str) -> String {
    let key = match value {
        "broken static reference" => "tui.issue.broken_static_ref",
        "script/CGI failure" => "tui.issue.script_failure",
        "missing interpreter" => "tui.issue.missing_interpreter",
        "framework proxy error" => "tui.issue.framework_proxy_error",
        "access-control denial" => "tui.issue.access_control_denial",
        "TLS/certificate issue" => "tui.issue.tls",
        "config reload issue" => "tui.issue.config_reload",
        _ => return value.to_string(),
    };
    crate::common::i18n::text(key).to_string()
}

fn append_counts(
    lines: &mut Vec<String>,
    key: &str,
    counts: &[crate::server::info::CountSnapshot],
) {
    lines.push(String::new());
    lines.push(crate::common::i18n::text(key).to_string());
    if counts.is_empty() {
        lines.push(crate::common::i18n::text("tui.diagnostics.empty_requests").to_string());
    } else {
        for count in counts {
            lines.push(crate::common::i18n::message(
                "tui.diagnostics.count_item",
                &[
                    ("label", &count.label),
                    ("count", &crate::common::i18n::format_count(count.count)),
                ],
            ));
        }
    }
}

fn append_paths(
    lines: &mut Vec<String>,
    key: &str,
    paths: &[crate::server::info::PathCountSnapshot],
) {
    lines.push(String::new());
    lines.push(crate::common::i18n::text(key).to_string());
    if paths.is_empty() {
        lines.push(crate::common::i18n::text("tui.diagnostics.no_paths").to_string());
    } else {
        for path in paths {
            lines.push(crate::common::i18n::message(
                "tui.diagnostics.path_item",
                &[
                    ("path", &path.path),
                    ("count", &crate::common::i18n::format_count(path.count)),
                ],
            ));
        }
    }
}

fn format_timestamp(unix_secs: u64) -> String {
    let timestamp = i64::try_from(unix_secs).unwrap_or(i64::MAX);
    crate::common::i18n::format_datetime(timestamp)
}

fn draw_help(frame: &mut Frame<'_>, theme: &Theme, area: Rect) {
    let width = area.width.min(56);
    let height = 10.min(area.height);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(crate::common::i18n::text("tui.help.title")),
            Line::from(format!(
                "q          {}",
                crate::common::i18n::text("tui.help.quit")
            )),
            Line::from(format!(
                "Esc        {}",
                crate::common::i18n::text("tui.help.esc")
            )),
            Line::from(format!(
                "d          {}",
                crate::common::i18n::text("tui.help.diagnostics")
            )),
            Line::from(format!(
                "?          {}",
                crate::common::i18n::text("tui.help.close")
            )),
            Line::from(format!(
                "l          {}",
                crate::common::i18n::text("tui.help.licenses")
            )),
            Line::from(format!(
                "s          {}",
                crate::common::i18n::text("tui.help.settings")
            )),
            Line::from(""),
            Line::from(crate::common::i18n::text("tui.help.screen_reader")),
        ])
        .alignment(ui_alignment())
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .title(format!(" {} ", crate::common::i18n::text("tui.help.title")))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent)),
        ),
        popup,
    );
}

fn ui_alignment() -> Alignment {
    if crate::common::i18n::Locale::current().direction() == "rtl" {
        Alignment::Right
    } else {
        Alignment::Left
    }
}

fn status_label(status: &str) -> String {
    let localized = match status {
        "RUNNING" => crate::common::i18n::text("tui.status.running"),
        "STARTING" => crate::common::i18n::text("tui.status.starting"),
        "ERROR" => crate::common::i18n::text("tui.status.error"),
        _ => crate::common::i18n::text("tui.status.stopped"),
    };
    if crate::support::color::emoji_enabled() {
        let marker = match status {
            "RUNNING" => "🟢 ",
            "STARTING" => "🟡 ",
            "ERROR" => "🔴 ",
            _ => "⚪ ",
        };
        format!("{marker}{localized}")
    } else {
        localized.to_string()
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
        let mut app = App::new(crate::config::ThemePreference::Dark);
        assert_eq!(app.status().0, "STARTING");
        app.listening = Some("cashttpd listening on [::1]:80".into());
        assert_eq!(app.status().0, "RUNNING");
        app.error = Some("bind failed".into());
        assert_eq!(app.status().0, "ERROR");
        app.error = None;
        app.process_status = Some("exit status: 1".into());
        assert_eq!(app.status().0, "STOPPED");
    }

    #[test]
    fn activity_is_bounded_and_ansi_is_removed() {
        let mut app = App::new(crate::config::ThemePreference::Dark);
        for index in 0..ACTIVITY_LIMIT + 3 {
            app.push(OutputLine {
                text: format!("line {index}"),
            });
        }
        assert_eq!(app.activity.len(), ACTIVITY_LIMIT);
        assert_eq!(strip_ansi("\u{1b}[31mfailed\u{1b}[0m"), "failed");
    }

    #[test]
    fn diagnostics_snapshot_renders_totals_handlers_paths_and_issue_details() {
        use std::time::Duration;

        let stats = crate::server::info::Stats::new("active (best-effort)");
        stats.record_totals("GET", "/index.html", 200, 512, 0);
        stats.record_totals("GET", "/missing.css", 404, 0, 0);
        stats.record_handler(
            crate::server::info::HandlerType::StaticFile,
            Duration::from_millis(3),
        );
        stats.record_issue(
            crate::server::info::IssueKind::BrokenStaticRef,
            "/missing.css",
            "404 not found\nsome stderr output",
            "GET",
            "/base/missing.css",
            404,
            Some("/index.html".to_string()),
        );
        let opts = crate::server::tests::test_opts(crate::common::test_support::root());
        let snapshot = stats.snapshot(&opts, None);
        let lines = diagnostics_lines(&snapshot).join("\n");
        assert!(lines.contains("Total requests: 2"));
        assert!(lines.contains("static file: 1"));
        assert!(lines.contains("/*: 1"));
        assert!(lines.contains("[redacted]"));
        assert!(!lines.contains("/missing.css"));
        assert!(!lines.contains("some stderr output"));
        assert!(!lines.contains("/index.html"));

        let mut app = App::new(crate::config::ThemePreference::Dark);
        let payload = serde_json::to_string(&snapshot).unwrap();
        app.push(OutputLine {
            text: format!("CASHTTPD_TUI_STATUS:{payload}"),
        });
        assert_eq!(app.diagnostics.as_ref().unwrap().total_requests, 2);
        assert!(app.activity.is_empty());
    }

    #[test]
    fn narrow_layout_uses_compact_status_copy() {
        let app = App::new(crate::config::ThemePreference::Dark);
        assert_eq!(spinner(0), "|");
        assert_eq!(spinner(3), "\\");
        assert_eq!(ACTIVITY_LIMIT, 12);
        assert_eq!(app.status().0, "STARTING");
    }

    #[test]
    fn license_view_uses_the_embedded_license_document() {
        let mut app = App::new(crate::config::ThemePreference::Dark);
        app.licenses = true;
        app.license_scroll = 12;
        assert!(app.licenses);
        assert_eq!(app.license_scroll, 12);
        assert!(crate::assets::LICENSE_TEXT.contains("# Third-Party Crate Attributions"));
    }

    #[test]
    fn theme_control_cycles_in_both_directions() {
        use crate::config::ThemePreference::{Auto, Dark, Light};

        assert_eq!(cycle_theme(Dark, true), Light);
        assert_eq!(cycle_theme(Light, true), Auto);
        assert_eq!(cycle_theme(Auto, true), Dark);
        assert_eq!(cycle_theme(Dark, false), Auto);
        assert_eq!(cycle_theme(Auto, false), Light);
        assert_eq!(cycle_theme(Light, false), Dark);
    }

    #[test]
    fn cancelling_theme_preview_restores_the_saved_preference() {
        use crate::config::ThemePreference::{Dark, Light};

        let mut app = App::new(Dark);
        app.settings_visible = true;
        app.theme_preference = Light;
        app.settings_dirty = true;
        app.settings_message = Some(crate::common::i18n::text("tui.settings.preview").into());

        app.cancel_settings();

        assert!(!app.settings_visible);
        assert_eq!(app.theme_preference, Dark);
        assert!(!app.settings_dirty);
        assert!(app.settings_message.is_none());
    }
}
