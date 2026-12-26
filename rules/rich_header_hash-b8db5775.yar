rule Sightlines_rich_header_hash_b8db5775_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-b8db5775"
        date = "2026-12-05"
        campaign = "rich_header_hash-b8db5775"
        family = ""
        hash = "0012f2d8f07276ce8327cbce7b524070047d9c19c335b5931192b00e7e0e4b53"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-b8db5775.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "missing IENDshort STEGR1 payloadbad png signaturemi8 bad opcode" ascii
        $s1 = "ARKED_FOR_DELETEERROR_NO_IMPERSONATION_TOKENRPC_X_BAD_STUB_DATACleanContinueStableDied" ascii
        $s2 = "[NotFoundNoGadgetshort respnamed_pipe: short fragnamed_pipe: frag > recv_capnamed_pipe: bad frag_len" ascii
        $s3 = "current exe path unavailablepng inflate failedunsupported png formatmissing STEGR1 trailer after IEN" ascii
        $s4 = "H`dce short response bodydce short resp\\Device\\NamedPipe\\ntsvcs" ascii
        $s5 = "named_pipe: zero readnamed_pipe: recv overflownamed_pipe: short writenamed_pipe: empty req" ascii
        $s6 = "MutantSsnNtStatusFaultFailUnexpectedPduProtocol" ascii
        $s7 = "invalid inputpath too longmodule not foundexport not foundforwarded export unsupported" ascii
        $s8 = "#NtAdjustPrivilegesToken SSN error: " ascii
        $s9 = "short svc handleshort svc rccfg typecfg startcfg errctlchange rcclose rcstart rcshort scm handleshor" ascii
        $s10 = "R_INSUFFICIENT_BUFFERERROR_INVALID_SERVICE_CONTROLERROR_SERVICE_ALREADY_RUNNINGERROR_SERVICE_DISABLE" ascii
        $s11 = "DERROR_SERVICE_DOES_NOT_EXISTERROR_SERVICE_CANNOT_ACCEPT_CTRLERROR_SERVICE_NOT_ACTIVEERROR_SERVICE_M" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4532224 and 9 of them
}
