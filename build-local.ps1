Write-Host "Building TechnitiumLibrary"
if (-not (Test-Path "../TechnitiumLibrary/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj")) {
    throw "TechnitiumLibrary not found!"
}
dotnet build ../TechnitiumLibrary/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj --configuration Release

Write-Host "Building TechnitiumRPZ"
dotnet build ./TechnitiumRPZ.csproj --configuration Release

Write-Host "Building TechnitiumRPZ.zip"
$currentFolder = Get-Location

$output = Join-Path $currentFolder "bin/Release"
$package = Join-Path $currentFolder "TechnitiumRPZ-package"
$archive = Join-Path $currentFolder "TechnitiumRPZ.zip"

New-Item -ItemType Directory -Path $package -Force | Out-Null
foreach ($file in @("TechnitiumRPZ.dll", "TechnitiumRPZ.deps.json", "dnsApp.config", "README.md")) {
    $source = Join-Path $output $file
    if (-not (Test-Path $source)) {
        throw "Expected package file was not produced: $source"
    }
    Copy-Item $source $package
}

Compress-Archive -Path (Join-Path $package "*") -DestinationPath $archive -Force
Write-Host "Build complete"