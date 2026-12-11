rule Sightlines_tlsh_8a18597c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8a18597c"
        date = "2026-12-08"
        campaign = "tlsh-8a18597c"
        family = ""
        hash = "861a302bf0a8919585568329bea143c70ef7dbc9939ced0654f7497ae20f8f12"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8a18597c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  echo Usage: codex-ticketing [--version^|--help]" ascii
        $s1 = "  echo        codex-ticketing [server arguments]" ascii
        $s2 = "set \"RC=%ERRORLEVEL%\"" ascii
        $s3 = "call run.cmd %*" ascii
        $s4 = "pushd \"%~dp0\"" ascii
        $s5 = "@echo off" ascii
    condition:
        filesize < 1048576 and 6 of them
}
