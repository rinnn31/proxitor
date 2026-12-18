param(
    [string]$NdkPath = "",
    [string[]]$Abis = @("arm64-v8a", "armeabi-v7a", "x86_64"),
    [int]$ApiLevel = 26
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$CoreDir = Join-Path $RepoRoot "core"
$OutBase = Join-Path $RepoRoot "android\app\src\main\jniLibs"
$HeaderOut = Join-Path $RepoRoot "android\app\src\main\cpp\include"

if (-not $NdkPath) {
    if ($env:ANDROID_NDK_HOME -and (Test-Path $env:ANDROID_NDK_HOME)) {
        $NdkPath = $env:ANDROID_NDK_HOME
    } else {
        $sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { "$env:LOCALAPPDATA\Android\Sdk" }
        $ndkRoot = Join-Path $sdkRoot "ndk"
        if (-not (Test-Path $ndkRoot)) {
            throw "Android NDK not found under $ndkRoot. Pass -NdkPath explicitly."
        }
        $latest = Get-ChildItem $ndkRoot -Directory | Where-Object { $_.Name -match '^\d+\.' } | Sort-Object Name -Descending | Select-Object -First 1
        if (-not $latest) {
            throw "No versioned NDK folder found under $ndkRoot."
        }
        $NdkPath = $latest.FullName
    }
}

$ToolchainBin = Join-Path $NdkPath "toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path $ToolchainBin)) {
    throw "NDK LLVM toolchain not found at $ToolchainBin"
}

Write-Host "Using NDK: $NdkPath"
New-Item -ItemType Directory -Force -Path $HeaderOut | Out-Null

$AbiMap = @{
    "arm64-v8a"   = @{ GoArch = "arm64"; GoArm = "";  Clang = "aarch64-linux-android$ApiLevel-clang.cmd" }
    "armeabi-v7a" = @{ GoArch = "arm";   GoArm = "7"; Clang = "armv7a-linux-androideabi$ApiLevel-clang.cmd" }
    "x86_64"      = @{ GoArch = "amd64"; GoArm = "";  Clang = "x86_64-linux-android$ApiLevel-clang.cmd" }
}

$AbiList = @()
foreach ($item in $Abis) {
    foreach ($part in ($item -split ',')) {
        $trimmed = $part.Trim()
        if ($trimmed) { $AbiList += $trimmed }
    }
}

Push-Location $CoreDir
try {
    foreach ($abi in $AbiList) {
        if (-not $AbiMap.ContainsKey($abi)) {
            throw "Unsupported ABI: $abi"
        }
        $info = $AbiMap[$abi]
        $cc = Join-Path $ToolchainBin $info.Clang
        if (-not (Test-Path $cc)) {
            throw "Clang wrapper not found: $cc"
        }
        $outDir = Join-Path $OutBase $abi
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
        $outSo = Join-Path $outDir "libproxitor_core.so"

        Write-Host "Building $abi -> $outSo"
        $env:CGO_ENABLED = "1"
        $env:GOOS = "android"
        $env:GOARCH = $info.GoArch
        if ($info.GoArm) { $env:GOARM = $info.GoArm } else { Remove-Item Env:\GOARM -ErrorAction SilentlyContinue }
        $env:CC = $cc
        $env:CGO_LDFLAGS = "-Wl,-soname,libproxitor_core.so -Wl,-z,max-page-size=16384"

        & go build -trimpath "-ldflags=-s -w -extldflags=-Wl,-soname,libproxitor_core.so,-z,max-page-size=16384" -buildmode=c-shared -o $outSo ./ffi
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $abi (exit $LASTEXITCODE)"
        }

        $genHeader = Join-Path $outDir "libproxitor_core.h"
        if (Test-Path $genHeader) {
            Remove-Item -Force $genHeader
        }
    }
} finally {
    Pop-Location
}

Write-Host "Build completed cleanly!"
