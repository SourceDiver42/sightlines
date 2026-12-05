rule Sightlines_tlsh_82cae8bd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-82cae8bd"
        date = "2026-12-01"
        campaign = "tlsh-82cae8bd"
        family = ""
        hash = "15ab9397c601cb2fdfe5800bcb5929bcbdbbc88bab13af78262c14557070346c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-82cae8bd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "{invalid syntax}{recursion limit reached}?`fmt::Error`s should be impossible without a `fmt::Formatt" ascii
        $s1 = "+ (FormatMessageW() returned invalid UTF-16)" ascii
        $s2 = "IsADirectoryDirectoryNotEmptyReadOnlyFilesystemFilesystemLoopStaleNetworkFileHandleInvalidInputInval" ascii
        $s3 = "DeadlockCrossesDevicesTooManyLinksInvalidFilenameArgumentListTooLongInterruptedUnsupportedUnexpected" ascii
        $s4 = "bortedNotConnectedAddrInUseAddrNotAvailableNetworkDownBrokenPipeAlreadyExistsWouldBlockNotADirectory" ascii
        $s5 = "EmptyInvalidDigitPosOverflowNegOverflowZeroNotAPowerOfTwo" ascii
        $s6 = "idDataTimedOutWriteZeroStorageFullNotSeekableQuotaExceededFileTooLargeResourceBusyExecutableFileBusy" ascii
        $s7 = "cmd.exe /e:ON /v:OFF /d /c \"batch file arguments are invalid" ascii
        $s8 = "fatal runtime error: I/O error: operation failed to complete synchronously, aborting" ascii
        $s9 = "fatal runtime error: the System allocator may not use TLS with destructors, aborting" ascii
        $s10 = "NotFoundPermissionDeniedConnectionRefusedConnectionResetHostUnreachableNetworkUnreachableConnectionA" ascii
        $s11 = "called `Option::unwrap()` on a `None` value" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 3 of them
}
