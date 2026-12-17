# Non-secret SealMux diagnostics wrapper for Windows PowerShell.
& sealmux doctor --json @args
exit $LASTEXITCODE
