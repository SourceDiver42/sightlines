rule Sightlines_tlsh_3b0050aa_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3b0050aa"
        date = "2026-12-24"
        campaign = "tlsh-3b0050aa"
        family = ""
        hash = "1106f0e48454637236c4a91d68d23ef24407082c50ffceba5979b02b4dfeff80"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3b0050aa.json"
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
