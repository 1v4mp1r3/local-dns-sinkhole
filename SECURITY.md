# Security Policy

Holepunch DNS is a defensive local DNS filtering tool. Use it only on networks and devices you own or administer.

Do not use this project to force DNS settings onto third-party devices, intercept traffic without consent, or operate an open public resolver. The default listener is loopback-only; exposing it requires the explicit `--allow-non-loopback` flag.

Reports about unsafe defaults, parser bugs, cache issues, denial-of-service risks, dashboard exposure, or documentation mistakes are welcome.

