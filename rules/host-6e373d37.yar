rule Sightlines_host_6e373d37_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-6e373d37"
        date = "2026-12-20"
        campaign = "host-6e373d37"
        family = "mirai"
        hash = "046dc66ac86102487089343583647718e56c38b067618c60cbf93d801cfc7bf5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-6e373d37.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ik~mhhe+1*4$,Hmjq|?$Ej`vkm`$51?$WI)B=22F-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$WeiwqjcFvkswav+6=*4" ascii
        $s1 = "Ik~mhhe+1*4$,Hmjq|?$Ej`vkm`$52?$WI)W=7<F-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+506*4*4*4$Ik" ascii
        $s2 = "Ik~mhhe+1*4$,\\55?$Hmjq|$|<2[20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+506*4*4*4$Webevm+173*7" ascii
        $s3 = "Ik~mhhe+1*4$,Iegmjpkwl?$Mjpah$Ieg$KW$\\$54[51[3-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+506*4*" ascii
        $s4 = "Ik~mhhe+1*4$,Smj`ksw$JP$55*4?$Smj20?$|20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+57<*4*4*4$We" ascii
        $s5 = "Ik~mhhe+1*4$,Smj`ksw$JP$54*4?$Smj20?$|20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+506*4*4*4$We" ascii
        $s6 = "Ik~mhhe+1*4$,Iegmjpkwl?$Mjpah$Ieg$KW$\\$54[51[3-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+504*4*" ascii
        $s7 = "Ik~mhhe+1*4$,Smj`ksw$JP$54*4?$Smj20?$|20-$EtthaSafOmp+173*72$,OLPIH($hmoa$Cagok-$Glvkia+504*4*4*4$We" ascii
        $s8 = "Ik~mhhe+1*4$,mTe`?$GTQ$KW$5<[0$hmoa$Ieg$KW$\\-$EtthaSafOmp+241*5*51$,OLPIH($hmoa$Cagok-$Ravwmkj+5<*0$" ascii
        $s9 = "Ik~mhhe+1*4$,Iegmjpkwl?$Mjpah$Ieg$KW$\\$54[51[3-$EtthaSafOmp+241*5*51$,OLPIH($hmoa$Cagok-$Ravwmkj+5<*" ascii
        $s10 = "Ik~mhhe+1*4$,mTlkja?$GTQ$mTlkja$KW$5<[0$hmoa$Ieg$KW$\\-$EtthaSafOmp+241*5*51$,OLPIH($hmoa$Cagok-$GvmK" ascii
        $s11 = "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\" SOAP-ENV:encodingStyle" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
