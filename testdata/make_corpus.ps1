<#
.SYNOPSIS
    Builds the real-image test corpus: a small NTFS volume written by Windows.

.DESCRIPTION
    Every other test in this repository builds NTFS structures byte by byte in
    Go, which proves the parsers against bytes libntfs itself wrote. This script
    produces the other half of the picture: a volume Windows formatted and
    populated, carrying one of each shape the library claims to handle.

    It creates a VHD, formats it NTFS, writes the fixtures, copies the raw
    volume out, and compresses it to testdata/ntfs-corpus.img.gz. The copy is
    taken from the volume device rather than the VHD file, so the output starts
    at the NTFS boot sector with no partition table in front of it — which is
    what libntfs.Open expects.

    REQUIRES ADMINISTRATOR. Creating, attaching, and formatting a virtual disk,
    and reading a raw volume device, all need elevation.

    On Linux, `mkntfs` produces an equivalent image without elevation, but it is
    ntfs-3g writing the structures rather than Windows, which is the point of
    this fixture. Prefer this script where you can run it.

.EXAMPLE
    # From an elevated PowerShell prompt, in the repository root:
    .\testdata\make_corpus.ps1

.NOTES
    The image is committed so tests need no tooling to run. Regenerate it only
    when the fixture set changes, and read the size delta before committing:
    the volume is mostly zeros and should compress to well under a megabyte.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot 'ntfs-corpus.img.gz'),
    [int]$SizeMB = 64,
    [string]$VhdPath = (Join-Path $env:TEMP 'libntfs-corpus.vhdx'),
    [string]$RawPath = (Join-Path $env:TEMP 'libntfs-corpus.img')
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must run from an elevated PowerShell prompt.'
}

$disk = $null

try {
    if (Test-Path $VhdPath) {
        Remove-Item $VhdPath -Force
    }

    Write-Host "Creating $SizeMB MB VHD at $VhdPath"
    New-VHD -Path $VhdPath -SizeBytes ($SizeMB * 1MB) -Fixed | Out-Null

    $disk = Mount-VHD -Path $VhdPath -Passthru | Initialize-Disk -PartitionStyle MBR -Passthru
    $partition = $disk | New-Partition -UseMaximumSize -AssignDriveLetter
    $volume = $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'LIBNTFS' -Confirm:$false

    $drive = "$($partition.DriveLetter):"
    Write-Host "Formatted $drive, writing fixtures"

    # --- Fixtures, one per shape the library distinguishes -------------------

    # A resident file: content small enough to live inside its MFT record.
    Set-Content -Path "$drive\resident.txt" -Value 'inline' -NoNewline

    # A non-resident file large enough to need clusters.
    $filler = [byte[]]::new(256KB)
    [System.Random]::new(1).NextBytes($filler)
    [IO.File]::WriteAllBytes("$drive\plain.bin", $filler)

    # A fragmented file: interleave two growing files so neither stays
    # contiguous, which is how fragmentation actually arises. The content repeats
    # every 4 KB, so the image still compresses well.
    $page = [byte[]]::new(4KB)
    [System.Random]::new(2).NextBytes($page)
    $chunk = [byte[]]($page * 16)
    $a = [IO.File]::Open("$drive\fragmented.bin", 'Create')
    $b = [IO.File]::Open("$drive\spacer.bin", 'Create')
    try {
        for ($i = 0; $i -lt 8; $i++) {
            $a.Write($chunk, 0, $chunk.Length); $a.Flush($true)
            $b.Write($chunk, 0, $chunk.Length); $b.Flush($true)
        }
    } finally {
        $a.Dispose(); $b.Dispose()
    }
    Remove-Item "$drive\spacer.bin" -Force

    # A sparse file: a hole between two written regions.
    & fsutil.exe file createnew "$drive\sparse.bin" 1048576 | Out-Null
    & fsutil.exe sparse setflag "$drive\sparse.bin" | Out-Null
    & fsutil.exe sparse setrange "$drive\sparse.bin" 4096 524288 | Out-Null

    # A compressed file: highly repetitive so NTFS actually compresses it.
    Set-Content -Path "$drive\compressed.txt" -Value ('A' * 200000) -NoNewline
    & compact.exe /C "$drive\compressed.txt" | Out-Null

    # A WOF-compacted file in each format. The hashes are taken first, so they
    # say what the content was and not what anything decoded it to. Each file is
    # 64 KB of text and x86 calls, 32 KB of noise, then more of both. The noise
    # fills whole chunks in every format, so Windows stores those raw. It is kept
    # small because the image holds it several times over.
    $mix = [IO.MemoryStream]::new()
    $random = [System.Random]::new(3)
    $text = [Text.Encoding]::UTF8.GetBytes('libntfs reads what CompactOS wrote. ' * 40)
    $noise = [byte[]]::new(32KB)
    $random.NextBytes($noise)
    foreach ($end in 64KB, 128KB) {
        while ($mix.Length -lt $end - 12KB) { $mix.Write($text, 0, $text.Length) }
        while ($mix.Length -le $end - 5) {
            $mix.WriteByte(0xE8)
            $mix.Write([BitConverter]::GetBytes($random.Next(-40000, 40000)), 0, 4)
        }
        while ($mix.Length -lt $end) { $mix.WriteByte(0) }
        if ($end -eq 64KB) { $mix.Write($noise, 0, $noise.Length) }
    }
    $mix.Write($text, 0, 777)
    $wofHashes = foreach ($format in 'XPRESS4K', 'XPRESS8K', 'XPRESS16K', 'LZX') {
        $name = "wof-$($format.ToLower()).bin"
        [IO.File]::WriteAllBytes("$drive\$name", $mix.ToArray())
        "$((Get-FileHash "$drive\$name" -Algorithm SHA256).Hash.ToLower())  $name"
        & compact.exe /C /F "/EXE:$format" "$drive\$name" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "compact /EXE:$format failed" }
    }
    [IO.File]::WriteAllText("$drive\wof-sha256.txt", ($wofHashes -join "`n") + "`n")

    # An alternate data stream, the classic hiding place.
    Set-Content -Path "$drive\host.txt" -Value 'visible content' -NoNewline
    Set-Content -Path "$drive\host.txt:Zone.Identifier" -Value "[ZoneTransfer]`r`nZoneId=3" -NoNewline

    # A directory with children, so index parsing has something to walk.
    New-Item -ItemType Directory -Path "$drive\docs" | Out-Null
    1..24 | ForEach-Object { Set-Content -Path "$drive\docs\file$_.txt" -Value "entry $_" -NoNewline }

    # Reparse points: a symlink and a junction.
    & cmd.exe /c mklink "$drive\link.txt" "$drive\host.txt" | Out-Null
    & cmd.exe /c mklink /J "$drive\junction" "$drive\docs" | Out-Null

    # A file whose names outgrow its MFT record: each hard link adds a
    # $FILE_NAME, and long ones fill a 1 KiB record within a few links, so
    # Windows moves them into extension records and writes an $ATTRIBUTE_LIST.
    # It is how the corpus checks that every extension record names its file
    # back, as TestCorpusAttributeListResolves expects (corpusHardLinks links).
    New-Item -ItemType Directory -Path "$drive\hardlinks" | Out-Null
    Set-Content -Path "$drive\hardlinks\original.txt" -Value 'one file, many names' -NoNewline
    $longName = 'n' * 100
    1..24 | ForEach-Object {
        & fsutil.exe hardlink create ("$drive\hardlinks\link{0:D2}-$longName.txt" -f $_) "$drive\hardlinks\original.txt" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "fsutil hardlink create failed for link $_" }
    }

    # A deleted file, recoverable from index slack.
    Set-Content -Path "$drive\deleted.txt" -Value 'this file is removed' -NoNewline
    Remove-Item "$drive\deleted.txt" -Force

    # Extended attributes are written by WSL rather than by Windows tooling. If
    # a WSL distribution is installed, write two files through it: one carrying
    # LXATTRB (mode and ownership) and one carrying a POSIX extended attribute.
    #
    # The second matters more than its size suggests. How WSL stores these is not
    # documented, so only a file WSL wrote can show that libntfs reads them right.
    $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($wsl) {
        $mount = "/mnt/$($partition.DriveLetter.ToString().ToLower())"

        # Without the mountpoint check, a drive WSL has not mounted would send
        # these files into the distribution's own file system. Without the
        # metadata mount option, chmod succeeds but records nothing.
        & wsl.exe -e sh -c "mountpoint -q $mount && cd $mount && echo posix > wsl-metadata.txt && chmod 754 wsl-metadata.txt && { stat -c %a wsl-metadata.txt | grep -qx 754 || { rm wsl-metadata.txt; false; }; }" 2>$null | Out-Null
        $modeOK = ($LASTEXITCODE -eq 0)

        & wsl.exe -e sh -c "mountpoint -q $mount && cd $mount && echo tagged > wsl-xattr.txt && { setfattr -n user.origin -v corpus wsl-xattr.txt || { rm wsl-xattr.txt; false; }; }" 2>$null | Out-Null
        $xattrOK = ($LASTEXITCODE -eq 0)

        if ($modeOK) {
            Write-Host 'Wrote a file through WSL, so the image carries LXATTRB'
        } else {
            Write-Warning 'WSL could not store a mode on the volume (is the drive mounted, with the metadata option?); the image has no LXATTRB'
        }

        if ($xattrOK) {
            Write-Host 'Set a POSIX extended attribute through WSL'
        } else {
            Write-Warning 'Could not set a POSIX extended attribute (is attr installed? try: sudo apt install attr). TestCorpusLinuxExtendedAttributes will skip.'
        }
    } else {
        Write-Warning 'No WSL found; the image will have no extended attributes'
    }

    # Flush everything to the volume before reading it back.
    [System.GC]::Collect()
    Start-Sleep -Seconds 2

    # --- Copy the raw volume out ---------------------------------------------

    Write-Host "Copying \\.\$drive to $RawPath"

    $source = [IO.File]::Open("\\.\$drive", 'Open', 'Read', 'ReadWrite')
    try {
        $sink = [IO.File]::Create($RawPath)
        try {
            $source.CopyTo($sink, 1MB)
        } finally {
            $sink.Dispose()
        }
    } finally {
        $source.Dispose()
    }

    Write-Host "Compressing to $OutputPath"
    $in = [IO.File]::OpenRead($RawPath)
    try {
        $out = [IO.File]::Create($OutputPath)
        try {
            $gzip = New-Object IO.Compression.GZipStream($out, [IO.Compression.CompressionLevel]::Optimal)
            try {
                $in.CopyTo($gzip, 1MB)
            } finally {
                $gzip.Dispose()
            }
        } finally {
            $out.Dispose()
        }
    } finally {
        $in.Dispose()
    }

    Remove-Item $RawPath -Force

    $size = (Get-Item $OutputPath).Length
    Write-Host "Wrote $OutputPath ($([math]::Round($size / 1KB, 1)) KB)"
    Write-Host 'Now run: go test -run TestCorpus ./...'
}
finally {
    if ($disk) {
        Dismount-VHD -Path $VhdPath -ErrorAction SilentlyContinue
    }
    if (Test-Path $VhdPath) {
        Remove-Item $VhdPath -Force -ErrorAction SilentlyContinue
    }
}
