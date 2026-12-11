rule Sightlines_tlsh_e9338197_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e9338197"
        date = "2026-12-09"
        campaign = "tlsh-e9338197"
        family = ""
        hash = "1eae8ad8e275c4ac0dba87fe85e949ba905832f1eef61712c740004ea7823b46"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e9338197.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const ENV = process.env.NODE_ENV || 'development';" ascii
        $s1 = "    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });" ascii
        $s2 = "  ensureDir(path.join(state.root, '.tmp'));" ascii
        $s3 = "  state.env = opts.env || process.env.NODE_ENV || state.env;" ascii
        $s4 = "  state.root = opts.root || process.cwd();" ascii
        $s5 = "const path = require('path');" ascii
        $s6 = "  if (state.ready) return state;" ascii
        $s7 = "const ROOT = process.cwd();" ascii
        $s8 = "const fs = require('fs');" ascii
        $s9 = "function ensureDir(dir) {" ascii
        $s10 = "function init(options) {" ascii
        $s11 = "  state.ready = true;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
