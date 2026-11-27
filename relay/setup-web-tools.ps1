# Install the pinned collector CLI locally, without changing global Vercel or login state.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$target = Join-Path $root 'tools/vercel-cli'
New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'vercel-cli/package.json'), (Join-Path $PSScriptRoot 'vercel-cli/package-lock.json') -Destination $target
npm ci --prefix $target --ignore-scripts --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { throw 'Pinned Vercel CLI installation failed' }
node (Join-Path $target 'node_modules/vercel/dist/vc.js') --version
if ($LASTEXITCODE -ne 0) { throw 'Pinned Vercel CLI verification failed' }
