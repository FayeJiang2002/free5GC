package nasMessage

import (
    "bytes"
    "encoding/binary"
    "fmt"

    "github.com/free5gc/nas/nasType"
)

type NetworkSliceSpecificAuthenticationComplete struct {
    // 3 bytes header: [EPD, SHT, MsgType]
    ExtendedProtocolDiscriminator uint8
    SecurityHeaderType            uint8
    MessageType                   uint8

    // 最小可用：EAP payload（LV-E）
    EAPMessage *nasType.EAPMessage
}

func NewNetworkSliceSpecificAuthenticationComplete(msgType uint8) *NetworkSliceSpecificAuthenticationComplete {
    m := &NetworkSliceSpecificAuthenticationComplete{
        ExtendedProtocolDiscriminator: Epd5GSMobilityManagementMessage,
        SecurityHeaderType:            0x00, // Plain NAS
        MessageType:                   msgType,
        EAPMessage:                    nasType.NewEAPMessage(0),
    }
    return m
}

func (a *NetworkSliceSpecificAuthenticationComplete) EncodeNetworkSliceSpecificAuthenticationComplete(buffer *bytes.Buffer) error {
    buffer.WriteByte(a.ExtendedProtocolDiscriminator)
    buffer.WriteByte(a.SecurityHeaderType)
    buffer.WriteByte(a.MessageType)

    eap := a.EAPMessage.GetEAPMessage()
    if len(eap) > 65535 {
        return fmt.Errorf("EAP too large: %d", len(eap))
    }
    binary.Write(buffer, binary.BigEndian, uint16(len(eap)))
    buffer.Write(eap)
    return nil
}

func (a *NetworkSliceSpecificAuthenticationComplete) DecodeNetworkSliceSpecificAuthenticationComplete(byteArray *[]byte) error {
    b := bytes.NewBuffer(*byteArray)

    a.ExtendedProtocolDiscriminator, _ = b.ReadByte()
    a.SecurityHeaderType, _ = b.ReadByte()
    a.MessageType, _ = b.ReadByte()

    var eapLen uint16
    if err := binary.Read(b, binary.BigEndian, &eapLen); err != nil {
        return err
    }
    eap := make([]byte, int(eapLen))
    if _, err := b.Read(eap); err != nil {
        return err
    }

    a.EAPMessage = nasType.NewEAPMessage(0)
    a.EAPMessage.SetLen(eapLen)
    a.EAPMessage.SetEAPMessage(eap)
    return nil
}
