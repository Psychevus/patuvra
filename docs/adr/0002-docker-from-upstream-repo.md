# ADR-0002: Docker Engine from download.docker.com, not Ubuntu's docker.io

Status: accepted - 2026-12-01

Ubuntu noble ships docker.io 29.1.3 which (as of 2026-12-01) lacks fixes for CVE-2026-41567
(High) and CVE-2026-42306 (High), fixed upstream in 29.5.1; upstream is 29.10.1. The Docker
repository key fingerprint is pinned in bootstrap (9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C
0EBF CD88) and unattended-upgrades is extended to the Docker origin. live-restore keeps
containers running across daemon upgrades (verified in T22).
Consequence: Compose is v5.x (upstream), verified compatible with pctl in the PoC.
