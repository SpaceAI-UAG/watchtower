# Service templates

These are templates, not automatically installed services. Replace absolute paths and users.
Copy watchtower.example.toml to a private deployment configuration and initialize its state.

First verify foreground Local Capture, CA trust for the actual applications, validator IPC,
and process discovery. A background service cannot answer an interactive privilege prompt.

On macOS, use a per-user LaunchAgent after approving the signed Network Extension.
Keep the metadata sensor as a separately configured privileged service if needed.

On Linux, preconfigure the capture helper for the dedicated deployment identity.
Do not run the entire Python proxy as root merely to make process discovery available.

Stop the service before changing capture settings. Stop foreground runs with Ctrl-C.
Normal shutdown lets mitmproxy remove its interception selection. Service removal does not
remove a CA installed manually; remove that specific CA separately if decommissioning.
