rule Sightlines_host_88d6f3d6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-88d6f3d6"
        date = "2026-12-24"
        campaign = "host-88d6f3d6"
        family = ""
        hash = "0fcc726272f5acd84cf5e23b426ad16a1ccefff3aaff762045c37a4ee3487445"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-88d6f3d6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/system/bin:/system/xbin" ascii
        $s1 = "/proc/device-tree/hypervisor" ascii
        $s2 = "/proc/self/cmdline" ascii
        $s3 = ".note.gnu.build-id" ascii
        $s4 = "/data/local/tmp/.r" ascii
        $s5 = "/proc/self/status" ascii
        $s6 = "/dev/shm/.r" ascii
        $s7 = "/var/tmp/.r" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 8 of them
}
