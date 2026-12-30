# Security

- The gateway token is a password: anyone holding it sends requests from
  your server's IP. Keep it in a secret store / env, never in git, chat,
  logs or shared links. Rotate it if it ever leaks. It is accepted only
  via headers, the JSON body, or the browse POST login form — never in a
  URL — so it stays out of access logs and browser history. Browse target
  URLs may appear in access logs.
- Do not publish your gateway URL.
- Keep the SSRF guard on; private-target exceptions are opt-in and narrow.
- Kill switch: delete `gateway.php` or stop the systemd service.
- Report issues privately to the repository owner instead of opening a
  public issue with exploit details.
