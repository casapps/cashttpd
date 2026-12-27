# Unfinished Work

- Verify generated TLS key readability and SIGHUP config/certificate reload as the service identity after privilege drop; update path ownership or reload handling if required.
- Apply SIGHUP reloads to sidecar listener settings and generated/configured service tokens, keeping the existing sidecar active if the new settings cannot be bound or validated.
- Exercise the generated completion adapters in their real supported shell runtimes; the completion engine tests cover candidates for every shell but do not execute Bash, Zsh, Fish, or PowerShell adapters.
- Run the remote provider CI checks after the required commit and push, and fix any failures before completion.
