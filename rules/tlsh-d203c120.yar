rule Sightlines_tlsh_d203c120_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d203c120"
        date = "2026-12-23"
        campaign = "tlsh-d203c120"
        family = ""
        hash = "49c0f50d94268652eebfee5ff6a394e62f65caf422c904650d91d06bc5decd14"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d203c120.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  RBX_LABS_USE_LOCAL_API === true ? 'http://127.0.0.1:3000' : RBX_API_PUBLIC_ORIGIN;" ascii
        $s1 = "/** Main API for ZIP/file tokens; empty = RBX_API_PUBLIC_ORIGIN */" ascii
        $s2 = " RBX_API_ORIGIN = http://127.0.0.1:3000 (" ascii
        $s3 = "/** Ship / server-only: false. Local dev with dev-server: true. */" ascii
        $s4 = "var RBX_LABS_PROBE_LOCAL_FIRST = false;" ascii
        $s5 = " * (hxp3yb9s.js, dxk5tj8n.js, popup). " ascii
        $s6 = " * RBX_LABS_PROBE_LOCAL_FIRST = true " ascii
        $s7 = "var RBX_LABS_USE_LOCAL_API = false;" ascii
        $s8 = " * RBX_LABS_USE_LOCAL_API = true " ascii
        $s9 = " * API base (no trailing slash)." ascii
        $s10 = "var RBX_API_MAIN_ORIGIN = '';" ascii
        $s11 = " RBX_API_ORIGIN / PUBLIC." ascii
    condition:
        filesize < 1048576 and 12 of them
}
