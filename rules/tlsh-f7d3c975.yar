rule Sightlines_tlsh_f7d3c975_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f7d3c975"
        date = "2026-12-04"
        campaign = "tlsh-f7d3c975"
        family = ""
        hash = "03a76c2d19532cb4ec5848a002fc289e467f7be521ea669876c32a29b6e33f0d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f7d3c975.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\";b.SaveToFile(TAXIELYOKUM.split(\"\\u2651\\u2651\\u2651\\u2651\\u2651\\u2651\").join(\"\"),2);junk_1='" ascii
        $s1 = "\";KOiddy=KELOPATAT.split(\"\\u2651\\u2651\").join(\"\");WEiddy=KOiddy.split(\"#\").join(\"\");FDGFDG=WEiddy.sp" ascii
        $s2 = "\";HAKUIP=FDGFDG.split(\"%\").join(\"\");SWEOPTY=HAKUIP.split(\"^\").join(\"\");MKLEOP=SWEOPTY.split(\"&\").joi" ascii
        $s3 = "\";Bi44y=Bi33ddy.split(\"!\").join(\"\");DWAYX=Bi44y.split(\"~\").join(\"\");KELOPATAT=DWAYX.split(\" \").join(" ascii
        $s4 = "';arrayOf_1=[1,2,3];arrayOf_2=[1,2,3];arrayOf_3=[1,2,3];objectAssign_1={a:1,b:2};objectAssign_2={a:1" ascii
        $s5 = "mes_3={a:1,b:2};getOwnPropertySymbols_1={a:1};getOwnPropertySymbols_2={a:1};getOwnPropertySymbols_3=" ascii
        $s6 = "\";Bi33ddy=AHONIAKO.split(\"?\").join(\"\");Bi44y=Bi33ddy.split(\"!\").join(\"\");DWAYX=Bi44y.split(\"~\").join" ascii
        $s7 = "_2={};setPrototypeOf_3={};create_1={};create_2={};create_3={};ERTERYUP=\"\\u2651\\u2651\\u2651\\u2651\\u26" ascii
        $s8 = "_2={};setPrototypeOf_3={};create_1={};create_2={};create_3={};THIfYZIP=\"\\u2651\\u2651\\u2651\\u2651\\u26" ascii
        $s9 = "');parse_1=parseInt('1234567890');parse_2=parseInt('1234567890');parse_3=parseInt('1234567890');floa" ascii
        $s10 = "riptors_3={a:1,b:2};getOwnPropertyNames_1={a:1,b:2};getOwnPropertyNames_2={a:1,b:2};getOwnPropertyNa" ascii
        $s11 = "651\\u2651\\u2651\\u2651\\u2651M\";rtIA=errBR.split(\"\\u2651\\u2651\\u2651\\u2651\").join(\"\");D=new ActiveXObj" ascii
    condition:
        filesize < 10217312 and 12 of them
}
