rule Sightlines_tlsh_be5ee9be_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-be5ee9be"
        date = "2026-10-31"
        campaign = "tlsh-be5ee9be"
        family = "mirai"
        hash = "2e971d553ba660eed23598951df1017c50a30c2d7bf24f0e984aa24f30fe93e6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-be5ee9be.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    fd = open(\"/var/run/.resolved.lock\", O_CREAT | O_RDWR, 0644);" ascii
        $s1 = "    int lk = open(\"/var/run/.pam_resolved.lock\", O_RDONLY);" ascii
        $s2 = "PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {" ascii
        $s3 = "PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {" ascii
        $s4 = "/lib/x86_64-linux-gnu/security/pam_resolved.so" ascii
        $s5 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s6 = "gcc -shared -fPIC -nostartfiles -o %s %s 2>/dev/null" ascii
        $s7 = "gcc -shared -fPIC -o %s %s -lpam 2>/dev/null" ascii
        $s8 = "/usr/lib/x86_64-linux-gnu/libnss_resolved_hook.so.2" ascii
        $s9 = "systemctl disable killer-helper.service 2>/dev/null;systemctl daemon-reload 2>/dev/null" ascii
        $s10 = "systemctl daemon-reload 2>/dev/null;systemctl enable killer-helper.service 2>/dev/null" ascii
        $s11 = "journalctl --rotate --vacuum-time=1s 2>/dev/null" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 3 of them
}
