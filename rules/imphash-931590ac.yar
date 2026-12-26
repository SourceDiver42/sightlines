rule Sightlines_imphash_931590ac_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-931590ac"
        date = "2026-12-05"
        campaign = "imphash-931590ac"
        family = ""
        hash = "02da889f70a6adaf4f7d077aedb265009e755fecc451725979a03adb6442638c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-931590ac.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Set Size Exceeded.*Error on call Winsock2 library function %s&Error on loading Winsock2 library (%s)" wide
        $s1 = "@GroupIndex cannot be less than a previous menu item's GroupIndex5Cannot create form. No MDI forms a" wide
        $s2 = "OLE error %.8x.Method '%s' not supported by automation object" wide
        $s3 = "DCOM not installed)\"%s\" DOMImplementation already registered;Property or Method \"%s\" is not supporte" wide
        $s4 = "Bits index out of range*Can't write to a read-only resource streamECheckSynchronize called from thre" wide
        $s5 = "List index out of bounds (%d)+Out of memory while expanding memory stream" wide
        $s6 = "%s5Could not convert variant of type (%s) into type (%s)=Overflow while converting variant of type (" wide
        $s7 = "Text exceeds memo capacity/Menu '%s' is already being used by another form" wide
        $s8 = "Invalid property value List capacity out of bounds (%d)" wide
        $s9 = "No help found for %s#No context-sensitive help installed$No topic-based help system installed" wide
        $s10 = "System\\CurrentControlSet\\Control\\Keyboard Layouts\\%.8x" ascii
        $s11 = "OLE control activation failed*Could not obtain OLE control window handle%License information for %s " wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1772064 and 12 of them
}
