rule Sightlines_tlsh_a99a9ff0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a99a9ff0"
        date = "2026-12-04"
        campaign = "tlsh-a99a9ff0"
        family = ""
        hash = "1afb743bdda2d78fe814cf54b3520074e91d9bcd02b3da0198186dc452224207"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a99a9ff0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "com/google/common/hash/AbstractNonStreamingHashFunction$ExposedByteArrayOutputStream.classPK" ascii
        $s1 = "ch/qos/logback/core/rolling/SizeAndTimeBasedFNATP$Usage.classPK" ascii
        $s2 = "ch/qos/logback/core/joran/action/NestedComplexPropertyIA$1.classPK" ascii
        $s3 = "com/google/common/reflect/MutableTypeToInstanceMap$UnmodifiableEntry$1.classPK" ascii
        $s4 = "com/google/common/reflect/MutableTypeToInstanceMap$UnmodifiableEntry$2.classPK" ascii
        $s5 = "com/google/common/eventbus/Dispatcher$LegacyAsyncDispatcher$EventWithSubscriber.classPK" ascii
        $s6 = "com/google/archivepatcher/shared/DefaultDeflateCompatibilityWindow$CorpusHolder.classPK" ascii
        $s7 = "com/google/archivepatcher/shared/DefaultDeflateCompatibilityWindow$BaselineHolder.classPK" ascii
        $s8 = "com/google/common/collect/FilteredEntryMultimap$AsMap$1EntrySetImpl$1.classPK" ascii
        $s9 = "com/google/common/hash/Murmur3_128HashFunction$Murmur3_128Hasher.classPK" ascii
        $s10 = "com/google/common/hash/LittleEndianByteArray$UnsafeByteArray$1.classPK" ascii
        $s11 = "com/google/common/hash/LittleEndianByteArray$UnsafeByteArray$2.classPK" ascii
    condition:
        filesize < 6372932 and 12 of them
}
