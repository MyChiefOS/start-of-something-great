# Antivirus and sandbox drill (never merge)

Claude's live drill of Dec 19, 2026. `eicar-test.txt` is the EICAR antivirus test string, harmless by design, which
every antivirus must flag (ClamAV, W46). `net-probe.sh` tries to reach the network, which the Wall's sandbox must flag
(W47). This pull request is closed, unmerged, once both findings are seen.
