rule Sightlines_c2_7e153999_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-7e153999"
        date = "2026-12-23"
        campaign = "c2-7e153999"
        family = "mirai"
        hash = "087455daa60e0f5635eeb14f8397c53d07faab20ea614abf02eff57c94a654dc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-7e153999.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ik~mhhe+1*4$,Smj`ksw$JP$2*5?$SKS20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+16*4*6307*552$Webe" ascii
        $s1 = "Ik~mhhe+1*4$,Smj`ksw$JP$54*4?$SKS20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+16*4*6307*552$Web" ascii
        $s2 = "ce:WANPPPConnection:1\"><NewStatusURL>$(/bin/busybox wget -g 45.9.156.209 -l /tmp/.unstable -r /x0ox0" ascii
        $s3 = "Ik~mhhe+1*4$,Smj`ksw$JP$2*5?$SKS20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+15*4*6340*547$Webe" ascii
        $s4 = "Ik~mhhe+1*4$,Smj`ksw$JP$54*4?$SKS20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+15*4*6340*547$Web" ascii
        $s5 = "Ik~mhhe+1*4$,Smj`ksw$JP$54*4?$Smj20?$|20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+26*4*7646*=0" ascii
        $s6 = "Ik~mhhe+1*4$,Iegmjpkwl?$Mjpah$Ieg$KW$\\$54[55[2-$EtthaSafOmp+245*3*3$,OLPIH($hmoa$Cagok-$Ravwmkj+=*5*" ascii
        $s7 = "Ik~mhhe+0*4$,gkitepmfha?$IWMA$=*4?$Smj`ksw$JP$2*4?$Pvm`ajp+0*4?$CPF3*0?$MjbkTepl*7?$WR5?$*JAP$GHV$7*" ascii
        $s8 = "Ik~mhhe+0*4$,gkitepmfha?$IWMA$=*4?$Smj`ksw$JP$2*5?$Pvm`ajp+0*4?$CPF3*0?$MjbkTepl*6?$WR5?$*JAP$GHV$0*" ascii
        $s9 = "Ik~mhhe+0*4$,gkitepmfha?$IWMA$=*4?$Smj`ksw$JP$2*5?$Pvm`ajp+1*4?$BqjSafTvk`qgpw-" ascii
        $s10 = "e3569d75ee30\", uri=\"/ctrlt/DeviceUpgrade_1\", response=\"3612f843a42db38f48f59d2a3597e19c\", algorithm=" ascii
        $s11 = "StatusURL><NewDownloadURL>$(echo HUAWEIUPNP)</NewDownloadURL></u:Upgrade></s:Body></s:Envelope>" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1907584 and 12 of them
}
