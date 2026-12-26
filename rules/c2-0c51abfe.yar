rule Sightlines_c2_0c51abfe_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-0c51abfe"
        date = "2026-12-24"
        campaign = "c2-0c51abfe"
        family = "mirai"
        hash = "9cccb03dae1fb3f90cb0a4c84a53df934d48e8597e8bf023d0b3d9c4db5ef54d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-0c51abfe.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "idof .sru >/dev/null 2>&1||pidof libworm.so >/dev/null 2>&1;then echo SRBUSY;exit 0;fi;echo SRFREE" ascii
        $s1 = "/proc/[0-9]*/exe;do case \"$(readlink $e 2>/dev/null)\" in */.sru*) echo SRBUSY;exit 0;;esac;done;if p" ascii
        $s2 = "for e in /proc/[0-9]*/exe;do case \"$(readlink $e 2>/dev/null)\" in */.sru*) exit 0;;esac;done;A=x64;c" ascii
        $s3 = "ntinue;;esac;[ $p -gt 1 ] 2>/dev/null&&kill -0 $p 2>/dev/null&&{ echo SRBUSY;exit 0;};done;for e in " ascii
        $s4 = "/?s=index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=shell_exec&vars[1][]=echo " ascii
        $s5 = "P=%s;chmod 777 $P 2>/dev/null;[ -x $P ]||exit 0;if command -v timeout >/dev/null 2>&1;then timeout 2" ascii
        $s6 = "So /tmp/.sru $u 2>/dev/null||uclient-fetch -q -O /tmp/.sru $u 2>/dev/null;[ -s /tmp/.sru ]&&break;do" ascii
        $s7 = "/index.php?s=index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=shell_exec&vars[1" ascii
        $s8 = "/?s=/index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=shell_exec&vars[1][]=echo" ascii
        $s9 = "host-kill lanes disabled (AIRUSU_NO_HOST_KILL)" ascii
        $s10 = "/public/index.php?s=/index/\\think\\app/invokefunction&function=call_user_func_array&vars[0]=shell_exe" ascii
        $s11 = "ll||continue;rm -f $t;x=$d/.x;:>$x 2>/dev/null||continue;chmod 700 $x 2>/dev/null||{ rm -f $x;contin" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1564984 and 12 of them
}
