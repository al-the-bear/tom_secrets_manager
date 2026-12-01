# Changelog

## 0.1.0

- The Windows service host `tom-secrets-service-host.exe <service name>
  <bootstrap path> [<log path>]`: starts `tom_secrets_service.exe` beside
  it in a job object, hands it a fresh admin key and the bootstrap path,
  reports the service running once the child answers ready, and passes
  stop, shutdown and pre-shutdown on by closing the child's standard input
  (20 seconds, then the job is ended). A child that ends by itself is
  reported stopped with its exit code as a service-specific error.
- The log (optional third argument): timestamped events, the status line's
  status and code, the child's further output and standard error.
- Outside Windows, a stub that says it is for Windows only and exits 2.
