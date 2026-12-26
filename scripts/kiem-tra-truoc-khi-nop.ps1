# Kiem tra truoc khi nop bai (NV6). Chay tu goc repo:
#   powershell -ExecutionPolicy Bypass -File scripts\kiem-tra-truoc-khi-nop.ps1
#   them -Mssv "MSSV1-MSSV2-MSSV3-MSSV4" de dat ten zip dung de.
param([string]$Mssv = "")
$ErrorActionPreference = "Continue"
$env:Path = "$env:Path;$env:USERPROFILE\.cargo\bin"
$root = Split-Path -Parent $PSScriptRoot
$fails = New-Object System.Collections.Generic.List[string]
function Check($ok, $msg) { if ($ok) { "[OK]   $msg" } else { "[LOI]  $msg"; $script:fails.Add($msg) } }

function Run-Cargo($dir, $cargoArgs) {
    Push-Location $dir
    try { $o = & cargo @cargoArgs 2>&1 | Out-String; return @{ Out = $o; Code = $LASTEXITCODE } }
    finally { Pop-Location }
}

function Count-Warnings($text) {
    $sum = 0
    foreach ($m in [regex]::Matches($text, "generated (\d+) warning")) { $sum += [int]$m.Groups[1].Value }
    if ($sum -gt 0) { return $sum }
    return ([regex]::Matches($text, "(?m)^warning: ")).Count
}

function Verify-Tree($dir, $label) {
    $src = Join-Path $dir "project_02_source"
    $b = Run-Cargo $src @("build", "--locked")
    $w = Count-Warnings $b.Out
    Check ($b.Code -eq 0) "$label : cargo build thanh cong"
    Check ($w -eq 0) "$label : cargo build khong canh bao (hien co $w dong warning)"
    $env:NOTES_STRICT = "1"
    $t = Run-Cargo $src @("test", "--locked", "--no-fail-fast")
    Check ($t.Code -eq 0) "$label : NOTES_STRICT=1 cargo test deu ok"
    Check ($t.Out -notmatch "CHUA CAI") "$label : khong con CHUA CAI"
    if ($t.Code -ne 0) { ($t.Out -split "`r?`n" | Select-String "FAILED|panicked|^error" | Select-Object -First 15) }
}

"=== 1. Cay nguon hien tai ==="
Check (Test-Path (Join-Path $root "project_02_source\Cargo.lock")) "co Cargo.lock"
$dirty = git -C $root status --porcelain
Check (-not $dirty) "git working tree sach (khong co thay doi chua commit)"
Verify-Tree $root "nguon"

"=== 2. Dong goi ==="
$stage = Join-Path $env:TEMP "nop_stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$tracked = @(git -C $root ls-files -- project_02_source project_02_test project_02_report)
Check ($tracked.Count -gt 0) "git ls-files co tep de dong goi ($($tracked.Count) tep)"
foreach ($rel in $tracked) {
    $dst = Join-Path $stage $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
    Copy-Item (Join-Path $root $rel) $dst -Force
}
$repDir = Join-Path $root "project_02_report"
New-Item -ItemType Directory -Force -Path (Join-Path $stage "project_02_report") | Out-Null
$pdfSrc = @(Get-ChildItem $repDir -Filter *.pdf -ErrorAction SilentlyContinue)
foreach ($p in $pdfSrc) { Copy-Item $p.FullName (Join-Path $stage "project_02_report\$($p.Name)") -Force }
$pdf = $pdfSrc
Check ($pdf.Count -ge 1) "project_02_report co file PDF bao cao"

$zipName = if ($Mssv) { "$Mssv.zip" } else { "kiem-tra.zip" }
$zip = Join-Path $env:TEMP $zipName
if (Test-Path $zip) { Remove-Item $zip -Force }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$za = [System.IO.Compression.ZipFile]::Open($zip, "Create")
try {
    $base = (Resolve-Path $stage).Path.TrimEnd('\') + '\'
    Get-ChildItem $stage -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($base.Length).Replace('\', '/')
        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($za, $_.FullName, $rel)
    }
} finally { $za.Dispose() }

$za = [System.IO.Compression.ZipFile]::OpenRead($zip)
$names = $za.Entries | ForEach-Object { $_.FullName }
$za.Dispose()
Check (-not ($names | Where-Object { $_ -match '(^|/)target/' })) "zip khong chua target/"
Check (-not ($names | Where-Object { $_ -match '(^|/)\.git(/|$)' })) "zip khong chua .git"
Check (-not ($names | Where-Object { $_ -match '(^|/)(\.env|[^/]*\.session|server-data\.json(\.tmp)?)$|(^|/)notes-data/' })) "zip khong chua du lieu chay thu, tep phien, .env"
$odd = @($names | Where-Object { $_ -match "\.json$" -and $_ -notmatch "(^|/)Cargo\." }); if ($odd.Count -gt 0) { "[LUU Y] zip co tep .json, kiem tra khong phai du lieu chay thu: " + ($odd -join ";") }
$allowed = @($tracked) + @($pdfSrc | ForEach-Object { "project_02_report/" + $_.Name })
$extra = @($names | Where-Object { $allowed -notcontains $_ })
Check ($extra.Count -eq 0) "moi tep trong zip deu nam trong git hoac la PDF bao cao$(if ($extra.Count) { ' - LA: ' + ($extra -join ';') })"
$secrets = @($env:NOTES_PEPPER, $env:NOTES_JWT_SECRET) | Where-Object { $_ -and $_.Length -ge 8 }
if ($secrets.Count -eq 0) { "[LUU Y] chua dat NOTES_PEPPER/NOTES_JWT_SECRET nen khong quet duoc gia tri bi mat that trong zip" }
else {
    $zs = [System.IO.Compression.ZipFile]::OpenRead($zip); $hit = New-Object System.Collections.Generic.List[string]
    foreach ($en in $zs.Entries) {
        $ms = New-Object System.IO.MemoryStream; $st = $en.Open(); $st.CopyTo($ms); $st.Close()
        $txt = [System.Text.Encoding]::GetEncoding(28591).GetString($ms.ToArray())
        foreach ($s in $secrets) { if ($txt.Contains($s)) { $hit.Add($en.FullName) } }
    }
    $zs.Dispose()
    Check ($hit.Count -eq 0) "zip khong chua gia tri NOTES_PEPPER/NOTES_JWT_SECRET that$(if ($hit.Count) { ' - TAI: ' + ($hit -join ';') })"
}
Check ($names -contains "project_02_source/Cargo.lock") "zip co Cargo.lock"
Check ($names -contains "project_02_source/Cargo.toml") "zip co Cargo.toml"
foreach ($d in "project_02_source/", "project_02_test/", "project_02_report/") {
    Check (($names | Where-Object { $_.StartsWith($d) }).Count -ge 1) "zip co thu muc $d"
}
$top = $names | ForEach-Object { $_.Split('/')[0] } | Sort-Object -Unique
Check ($top.Count -eq 3) "zip chi co 3 thu muc goc: $($top -join ', ')"
if ($Mssv) { Check ($Mssv -match '^\d+(-\d+){0,3}$') "ten zip dang MSSV1-MSSV2-... (chi so va dau gach)" }
else { "[LUU Y] chua truyen -Mssv: ten zip that phai la <MSSV1-MSSV2-MSSV3-MSSV4>.zip (MSSV xep theo danh sach lop)" }

"=== 3. Giai nen zip va dich lai (gia lap may khac) ==="
$ex = Join-Path $env:TEMP "nop_extract"
if (Test-Path $ex) { Remove-Item $ex -Recurse -Force }
[System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $ex)
Verify-Tree $ex "zip"

"=== KET QUA ==="
if ($fails.Count -eq 0) { "TAT CA DAT. Zip: $zip"; exit 0 }
"CON $($fails.Count) LOI:"; $fails | ForEach-Object { "  - $_" }
exit 1