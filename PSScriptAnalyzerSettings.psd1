@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'                       # the report logs to the console on purpose
        'PSUseSingularNouns'                          # private helpers return collections; plural is accurate
        'PSUseShouldProcessForStateChangingFunctions' # New-ReportLogger returns a delegate, there is nothing to -WhatIf
    )
}
