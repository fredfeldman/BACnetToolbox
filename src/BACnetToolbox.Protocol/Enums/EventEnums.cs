namespace BACnetToolbox.Protocol;

/// <summary>BACnetEventState [135 §21].</summary>
public enum EventState : ushort
{
    Normal = 0,
    Fault = 1,
    Offnormal = 2,
    HighLimit = 3,
    LowLimit = 4,
    LifeSafetyAlarm = 5,
}

/// <summary>BACnetEventType [135 §21]. 6 (complex) and 7 (buffer-ready, old) are deprecated.</summary>
public enum EventType : ushort
{
    ChangeOfBitstring = 0,
    ChangeOfState = 1,
    ChangeOfValue = 2,
    CommandFailure = 3,
    FloatingLimit = 4,
    OutOfRange = 5,
    ComplexEventType = 6,
    ChangeOfLifeSafety = 8,
    Extended = 9,
    BufferReady = 10,
    UnsignedRange = 11,
    AccessEvent = 13,
    DoubleOutOfRange = 14,
    SignedOutOfRange = 15,
    UnsignedOutOfRange = 16,
    ChangeOfCharacterstring = 17,
    ChangeOfStatusFlags = 18,
    ChangeOfReliability = 19,
    None = 20,
    ChangeOfDiscreteValue = 21,
    ChangeOfTimer = 22,
}

/// <summary>BACnetReliability [135 §21].</summary>
public enum Reliability : uint
{
    NoFaultDetected = 0,
    NoSensor = 1,
    OverRange = 2,
    UnderRange = 3,
    OpenLoop = 4,
    ShortedLoop = 5,
    NoOutput = 6,
    UnreliableOther = 7,
    ProcessError = 8,
    MultiStateFault = 9,
    ConfigurationError = 10,
    CommunicationFailure = 12,
    MemberFault = 13,
    MonitoredObjectFault = 14,
    Tripped = 15,
    LampFailure = 16,
    ActivationFailure = 17,
    RenewDhcpFailure = 18,
    RenewFdRegistrationFailure = 19,
    RestartAutoNegotiationFailure = 20,
    RestartFailure = 21,
    ProprietaryCommandFailure = 22,
    FaultsListed = 23,
    ReferencedObjectFault = 24,
    MultiStateOutOfRange = 25,
}

/// <summary>BACnetNotifyType [135 §21].</summary>
public enum NotifyType : byte
{
    Alarm = 0,
    Event = 1,
    AckNotification = 2,
}

/// <summary>BACnetLifeSafetyOperation [135 §21].</summary>
public enum LifeSafetyOperation : ushort
{
    None = 0,
    Silence = 1,
    SilenceAudible = 2,
    SilenceVisual = 3,
    Reset = 4,
    ResetAlarm = 5,
    ResetFault = 6,
    Unsilence = 7,
    UnsilenceAudible = 8,
    UnsilenceVisual = 9,
}

/// <summary>BACnetVTClass [135 §21].</summary>
public enum VtClass : ushort
{
    DefaultTerminal = 0,
    AnsiX364 = 1,
    DecVt52 = 2,
    DecVt100 = 3,
    DecVt220 = 4,
    Hp70094 = 5,
    Ibm3130 = 6,
}
