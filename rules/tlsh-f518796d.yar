rule Sightlines_tlsh_f518796d_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f518796d"
        date = "2026-12-20"
        campaign = "tlsh-f518796d"
        family = "agenttesla"
        hash = "5445c70749389dc08d40c5be2a30dd8b69458bc25fa03448ea10ea5ecd7c8a69"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f518796d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "tOfNoRbDiskSpace = 1) OR (OutOfDiskSpace = 1 AND PROMPTROLLBACKCOST=\"F\")DoActionWixUIPrintEula[WixUI" ascii
        $s1 = "xUI_Bmp_NewWixUI_Bmp_UpWIXUI_EXITDIALOGOPTIONALCHECKBOX1LicenseAcceptedcmpB50CFB8CB1126D4CBE57E69BB7" ascii
        $s2 = "ange\"WixUI_InstallMode = \"Repair\"WixUI_InstallMode = \"Remove\"ALLUSERSNOT ALLUSERSWIXUI_EXITDIALOGOPT" ascii
        $s3 = " space.{\\WixUI_Font_Title}Out of Disk SpaceVolumeListVolumeCostList{120}{70}{70}{70}{70}OutOfDiskDlg" ascii
        $s4 = "SetTargetPath[WIXUI_INSTALLDIR]SpawnDialogEndDialogWixUI_InstallMode = \"InstallCustom\"WixUI_InstallM" ascii
        $s5 = "WixUI_InstallMode = \"Remove\" AND NOT ALLUSERSHideInstalledARPNOMODIFYARPNOREPAIRARPNOREMOVENewDialog" ascii
        $s6 = "1 AND OutOfNoRbDiskSpace = 0 AND PROMPTROLLBACKCOST=\"D\"EnableRollbackFalse(OutOfDiskSpace = 1 AND Ou" ascii
        $s7 = "{\\nofchars9845}{\\*\\company None of Your Business, Inc.}{\\nofcharsws11549}{\\vern24579}}\\widowctrl\\ftn" ascii
        $s8 = "Restart0WixUIRMOption~=\"UseRM\"SpawnWaitDialogCostingComplete = 1OutOfDiskSpace <> 1OutOfDiskSpace = " ascii
        $s9 = "...ShowNOT Installed OR (Installed AND (RESUME OR Preselected) AND NOT PATCH)WixUI_InstallMode = \"Ch" ascii
        $s10 = "izardOptionalText[WIXUI_EXITDIALOGOPTIONALTEXT][WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT]WelcomeDlgThe S" ascii
        $s11 = "2{\\*\\panose 020b0604030504040204}Tahoma;}{\\f128\\froman\\fcharset238\\fprq2 Times New Roman CE;}{\\f129\\" ascii
    condition:
        filesize < 9494528 and 12 of them
}
