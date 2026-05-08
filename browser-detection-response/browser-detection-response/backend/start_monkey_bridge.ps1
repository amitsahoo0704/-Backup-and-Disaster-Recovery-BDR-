param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("file", "http")]
    [string]$Mode,

    [Parameter(Mandatory = $true)]
    [string]$Source,

    [string]$BdrUrl = "http://127.0.0.1:5050/monkey/event",

    [int]$PollInterval = 10
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

python "$scriptDir\infection_monkey_bridge.py" `
    --mode $Mode `
    --source $Source `
    --bdr-url $BdrUrl `
    --poll-interval $PollInterval
