$ErrorActionPreference = "Stop"

docker build --target handout --output dist .
if (-not (Test-Path "dist\radio")) {
    throw "Expected dist\radio to exist after Docker build."
}

New-Item -ItemType Directory -Force -Path "public" | Out-Null

$py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "py" }
& $py -c @"
import tarfile
from pathlib import Path

src = Path('dist/radio')
dst = Path('public/radio.tar.gz')
with tarfile.open(dst, 'w:gz') as tf:
    info = tf.gettarinfo(str(src), arcname='radio')
    info.mode = 0o755
    with src.open('rb') as f:
        tf.addfile(info, f)
print(f'Packaged {dst} ({dst.stat().st_size} bytes)')
"@
