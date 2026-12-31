"""Check that recording storage preserves the Unix mode evidence we inspect."""
from pathlib import Path
import stat
import tempfile

def ensure_posix_workspace(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix='defile-mode-check-', dir=directory) as stream:
        probe=Path(stream.name)
        for expected in (0o600,0o644,0o755):
            probe.chmod(expected)
            if stat.S_IMODE(probe.stat().st_mode) != expected:
                raise RuntimeError('Recording storage does not preserve Unix permission bits. Use native Linux storage under WSL; ordinary Linux checkouts need no separate mount.')
