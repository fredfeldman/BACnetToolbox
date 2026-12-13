namespace BACnetToolbox.Protocol;

/// <summary>Application tag numbers [135 §20.2.1.4].</summary>
public enum ApplicationTag : byte
{
    Null = 0,
    Boolean = 1,
    UnsignedInteger = 2,
    SignedInteger = 3,
    Real = 4,
    Double = 5,
    OctetString = 6,
    CharacterString = 7,
    BitString = 8,
    Enumerated = 9,
    Date = 10,
    Time = 11,
    ObjectIdentifier = 12,
}

/// <summary>Character set of a CharacterString [135 §20.2.9].</summary>
public enum CharacterSet : byte
{
    Utf8 = 0,
    /// <summary>IBM/Microsoft DBCS. Two octets of code page follow the character-set octet.</summary>
    IbmMicrosoftDbcs = 1,
    JisX0208 = 2,
    Ucs4 = 3,
    Ucs2 = 4,
    Iso88591 = 5,
}

/// <summary>APDU type, the high nibble of the first APDU octet [135 §20.1].</summary>
public enum PduType : byte
{
    ConfirmedRequest = 0,
    UnconfirmedRequest = 1,
    SimpleAck = 2,
    ComplexAck = 3,
    SegmentAck = 4,
    Error = 5,
    Reject = 6,
    Abort = 7,
}

/// <summary>BACnetConfirmedServiceChoice [135 §21].</summary>
public enum ConfirmedService : byte
{
    AcknowledgeAlarm = 0,
    ConfirmedCovNotification = 1,
    ConfirmedEventNotification = 2,
    GetAlarmSummary = 3,
    GetEnrollmentSummary = 4,
    SubscribeCov = 5,
    AtomicReadFile = 6,
    AtomicWriteFile = 7,
    AddListElement = 8,
    RemoveListElement = 9,
    CreateObject = 10,
    DeleteObject = 11,
    ReadProperty = 12,
    /// <summary>Removed in protocol revision 12; decode only.</summary>
    ReadPropertyConditional = 13,
    ReadPropertyMultiple = 14,
    WriteProperty = 15,
    WritePropertyMultiple = 16,
    DeviceCommunicationControl = 17,
    ConfirmedPrivateTransfer = 18,
    ConfirmedTextMessage = 19,
    ReinitializeDevice = 20,
    VtOpen = 21,
    VtClose = 22,
    VtData = 23,
    /// <summary>Removed in protocol revision 11; decode only.</summary>
    Authenticate = 24,
    /// <summary>Removed in protocol revision 11; decode only.</summary>
    RequestKey = 25,
    ReadRange = 26,
    LifeSafetyOperation = 27,
    SubscribeCovProperty = 28,
    GetEventInformation = 29,
    SubscribeCovPropertyMultiple = 30,
    ConfirmedCovNotificationMultiple = 31,
    ConfirmedAuditNotification = 32,
    AuditLogQuery = 33,
}

/// <summary>BACnetUnconfirmedServiceChoice [135 §21].</summary>
public enum UnconfirmedService : byte
{
    IAm = 0,
    IHave = 1,
    UnconfirmedCovNotification = 2,
    UnconfirmedEventNotification = 3,
    UnconfirmedPrivateTransfer = 4,
    UnconfirmedTextMessage = 5,
    TimeSynchronization = 6,
    WhoHas = 7,
    WhoIs = 8,
    UtcTimeSynchronization = 9,
    WriteGroup = 10,
    UnconfirmedCovNotificationMultiple = 11,
    UnconfirmedAuditNotification = 12,
    WhoAmI = 13,
    YouAre = 14,
}

/// <summary>Error class [135 §18]. 64–65535 proprietary.</summary>
public enum ErrorClass : ushort
{
    Device = 0,
    Object = 1,
    Property = 2,
    Resources = 3,
    Security = 4,
    Services = 5,
    Vt = 6,
    Communication = 7,
}

/// <summary>BACnetRejectReason [135 §18.8]. 64–255 proprietary.</summary>
public enum RejectReason : byte
{
    Other = 0,
    BufferOverflow = 1,
    InconsistentParameters = 2,
    InvalidParameterDataType = 3,
    InvalidTag = 4,
    MissingRequiredParameter = 5,
    ParameterOutOfRange = 6,
    TooManyArguments = 7,
    UndefinedEnumeration = 8,
    UnrecognizedService = 9,
    InvalidDataEncoding = 10,
}

/// <summary>BACnetAbortReason [135 §18.9]. 64–255 proprietary.</summary>
public enum AbortReason : byte
{
    Other = 0,
    BufferOverflow = 1,
    InvalidApduInThisState = 2,
    PreemptedByHigherPriorityTask = 3,
    SegmentationNotSupported = 4,
    SecurityError = 5,
    InsufficientSecurity = 6,
    WindowSizeOutOfRange = 7,
    ApplicationExceededReplyTime = 8,
    OutOfResources = 9,
    TsmTimeout = 10,
    ApduTooLong = 11,
}

/// <summary>BACnetSegmentation [135 §21].</summary>
public enum Segmentation : byte
{
    SegmentedBoth = 0,
    SegmentedTransmit = 1,
    SegmentedReceive = 2,
    NoSegmentation = 3,
}

/// <summary>NPDU message priority, bits 1–0 of the NPCI control octet [135 §6.2.2].</summary>
public enum NetworkPriority : byte
{
    Normal = 0,
    Urgent = 1,
    CriticalEquipment = 2,
    LifeSafety = 3,
}
