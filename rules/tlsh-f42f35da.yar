rule Sightlines_tlsh_f42f35da_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f42f35da"
        date = "2026-12-20"
        campaign = "tlsh-f42f35da"
        family = ""
        hash = "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f42f35da.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  if [ -z \"$ok\" ] && command -v python3 >/dev/null 2>&1; then python3 -c \"import urllib.request as u" ascii
        $s1 = "sid /tmp/.tda --bypass >/dev/null 2>&1 &\"; echo \"@reboot setsid /tmp/.tda --bypass >/dev/null 2>&1 &" ascii
        $s2 = "  if command -v crontab >/dev/null 2>&1; then" ascii
        $s3 = "  U=http://128.14.230.99:18090/agent" ascii
        $s4 = "export TD_PROJ" ascii
        $s5 = "  sleep 3" ascii
    condition:
        filesize < 1048576 and 6 of them
}
