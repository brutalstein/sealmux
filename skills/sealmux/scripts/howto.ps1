# Wrapper calling SealMux deterministic `howto` on Windows PowerShell (never handles secrets).
param(
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
    [string[]]$Query
)
$joined = ($Query -join ' ')
& sealmux howto $joined --shell powershell --json
exit $LASTEXITCODE
