rule Sightlines_tlsh_150f031d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-150f031d"
        date = "2026-12-08"
        campaign = "tlsh-150f031d"
        family = ""
        hash = "9efc73e9166aa06b68fb0610ed368ef2fd31c80f4742591043acdc3a6755ba57"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-150f031d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Bits index out of range*Can't write to a read-only resource streamECheckSynchronize called from thre" wide
        $s1 = "Not enough timers available@GroupIndex cannot be less than a previous menu item's GroupIndex5Cannot " wide
        $s2 = "%s5Could not convert variant of type (%s) into type (%s)=Overflow while converting variant of type (" wide
        $s3 = "System\\CurrentControlSet\\Control\\Keyboard Layouts\\%.8x" ascii
        $s4 = "create form. No MDI forms are currently active*A control cannot have itself as its parent" wide
        $s5 = "%s.Seek not implemented$Operation not allowed on sorted list$%s not in a class registration group" wide
        $s6 = "Invalid stream format$''%s'' is not a valid component name" wide
        $s7 = "Invalid variant operation%Invalid variant operation (%s%.8x)" wide
        $s8 = " - Dock zone has no control\"Unable to find a Table of Contents" wide
        $s9 = "This program must be run under Win32" ascii
        $s10 = "ad $%x, which is NOT the main thread" wide
        $s11 = "Software\\Borland\\Delphi\\Locales" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
