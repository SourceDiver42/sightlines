rule Sightlines_tlsh_15d22205_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-15d22205"
        date = "2026-12-21"
        campaign = "tlsh-15d22205"
        family = ""
        hash = "0d9e9a6ba0d319b8efb05faca954515fd4e6fff56c6929906ec925026882ac53"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-15d22205.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s1 = "Write)Format result longer than 4096 characters" wide
        $s2 = "The setup files are corrupted. Please obtain a new copy of the program." ascii
        $s3 = "Operation aborted%Exception %s in module %s at %p." wide
        $s4 = "Invalid variant operation\"Variant method calls not supported" wide
        $s5 = "!'%s' is not a valid integer value('%s' is not a valid floating point value" wide
        $s6 = "This installation was built with Inno Setup." wide
        $s7 = ".DEFAULT\\Control Panel\\International" ascii
        $s8 = "Variant is not an array!Variant array index out of bounds" wide
        $s9 = "<description>Inno Setup</description>" ascii
        $s10 = "'%s' is not a valid time!'%s' is not a valid date and time" wide
        $s11 = "This program must be run under Win32" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
