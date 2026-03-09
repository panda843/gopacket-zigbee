package packet

import (
	"fmt"
	"gopacket-zigbee/gopacket_layers"
	"gopacket-zigbee/utils"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/spf13/cast"
)

type PacketInfo struct {
	Id                   uint64         `json:"id"`
	Ieee802154           gopacket.Layer `json:"ieee_802154"`
	ZigbeeNWK            gopacket.Layer `json:"zigbee_nwk"`
	ZigbeeSecurityHeader gopacket.Layer `json:"zigbee_security_header"`
	ZigbeeAPS            gopacket.Layer `json:"zigbee_aps"`
	Raw                  string         `json:"raw"`
	RawBytes             []byte         `json:"raw_bytes"`
}

func (info *PacketInfo) ToString() string {
	body := ""
	if info.Ieee802154 != nil {
		frameTypeMap := map[uint8]string{
			0: "Beacon", 1: "Data", 2: "Acknowledgment", 3: "Command",
		}
		addrModeMap := map[uint8]string{
			0: "No Address", 2: "Short/16-bit", 3: "Long/64-bit",
		}
		frameVersionMap := map[uint8]string{
			0: "IEEE Std 802.15.4-2003", 1: "IEEE Std 802.15.4-2006",
		}
		ieee802154 := info.Ieee802154.(*gopacket_layers.IEEE802154)
		body += fmt.Sprintf("IEEE 802.15.4 Data, Src: 0x%04x, Dst: 0x%04x\n", ieee802154.SrcAddr, ieee802154.DestAddr)
		body += fmt.Sprintf("    Frame Control Field: 0x%04x, ", ieee802154.FrameControl)

		frameTypeStr := frameTypeMap[ieee802154.FrameControlInfo.FrameType]
		destAddrModeStr := addrModeMap[ieee802154.FrameControlInfo.DstAddrMode]
		frameVersionStr := frameVersionMap[ieee802154.FrameControlInfo.FrameVersion]
		srcAddrModeStr := addrModeMap[ieee802154.FrameControlInfo.SrcAddrMode]
		body += fmt.Sprintf("Frame Type: %s, ", frameTypeStr)
		if ieee802154.FrameControlInfo.AckRequest {
			body += "Acknowledge Request, "
		}
		if ieee802154.FrameControlInfo.PANIDCompression {
			body += "PAN ID Compression, "
		}
		body += fmt.Sprintf("Destination Addressing Mode: %s, ", destAddrModeStr)
		body += fmt.Sprintf("Frame Version: %s, ", frameVersionStr)
		body += fmt.Sprintf("Source Addressing Mode: %s\n", srcAddrModeStr)
		body += fmt.Sprintf("        .... .... .... .%03b = Frame Type: %s (0x%x)\n", ieee802154.FrameControlInfo.FrameType, frameTypeStr, ieee802154.FrameControlInfo.FrameType)
		body += fmt.Sprintf("        .... .... .... %d... = Security Enabled: %t\n", cast.ToInt(ieee802154.FrameControlInfo.SecurityEnabled), ieee802154.FrameControlInfo.SecurityEnabled)
		body += fmt.Sprintf("        .... .... ...%d .... = Frame Pending: %t\n", cast.ToInt(ieee802154.FrameControlInfo.FramePending), ieee802154.FrameControlInfo.FramePending)
		body += fmt.Sprintf("        .... .... ..%d. .... = Acknowledge Request: %t\n", cast.ToInt(ieee802154.FrameControlInfo.AckRequest), ieee802154.FrameControlInfo.AckRequest)
		body += fmt.Sprintf("        .... .... .%d.. .... = PAN ID Compression: %t\n", cast.ToInt(ieee802154.FrameControlInfo.PANIDCompression), ieee802154.FrameControlInfo.PANIDCompression)
		body += fmt.Sprintf("        .... .... %d... .... = Reserved: %t\n", cast.ToInt(ieee802154.FrameControlInfo.Reserved), ieee802154.FrameControlInfo.Reserved)
		body += fmt.Sprintf("        .... ...%d .... .... = Sequence Number Suppression: %t\n", cast.ToInt(ieee802154.FrameControlInfo.SequenceNumSuppression), ieee802154.FrameControlInfo.SequenceNumSuppression)
		body += fmt.Sprintf("        .... ..%d. .... .... = Information Elements Present: %t\n", cast.ToInt(ieee802154.FrameControlInfo.InfoElementsPresent), ieee802154.FrameControlInfo.InfoElementsPresent)
		body += fmt.Sprintf("        .... %02b.. .... .... = Destination Addressing Mode: %s (0x%x)\n", ieee802154.FrameControlInfo.DstAddrMode, destAddrModeStr, ieee802154.FrameControlInfo.DstAddrMode)
		body += fmt.Sprintf("        ..%02b .... .... .... = Frame Version: %s (%d)\n", ieee802154.FrameControlInfo.FrameVersion, frameVersionStr, ieee802154.FrameControlInfo.FrameVersion)
		body += fmt.Sprintf("        %02b.. .... .... .... = Source Addressing Mode: %s (0x%x)\n", ieee802154.FrameControlInfo.SrcAddrMode, srcAddrModeStr, ieee802154.FrameControlInfo.SrcAddrMode)
		body += fmt.Sprintf("    Sequence Number: %d\n", ieee802154.SequenceNumber)
		body += fmt.Sprintf("    Destination PAN: 0x%04x\n", ieee802154.DestPAN)
		body += fmt.Sprintf("    Destination: 0x%04x\n", ieee802154.DestAddr)
		if ieee802154.FrameControlInfo.SrcAddrMode == 3 {
			//a4:c1:38:f1:5a:85:9f:77 ieee802154.SrcAddrLong
			body += fmt.Sprintf("    Source: %s\n", ieee802154.FormatSrcAddrLong())
		} else {
			body += fmt.Sprintf("    Source: 0x%04x\n", ieee802154.SrcAddr)
		}
		body += fmt.Sprintf("    FCS: 0x%04x\n", ieee802154.FCS)
	}
	if info.ZigbeeNWK != nil {
		zigbeeNWK := info.ZigbeeNWK.(*gopacket_layers.ZigbeeNWK)
		frameTypeMap := map[uint8]string{0: "Data", 1: "Command", 2: "Inter-PAN"}
		discoverRouteMap := map[uint8]string{0: "Suppress", 1: "Enable"}
		discoverRouteStr := discoverRouteMap[zigbeeNWK.FrameControlInfo.DiscoverRoute]
		frameTypeStr := frameTypeMap[zigbeeNWK.FrameControlInfo.FrameType]
		body += fmt.Sprintf("ZigBee Network Layer %s, Dst: 0x%04X, Src: 0x%04X\n", frameTypeStr, zigbeeNWK.DestinationAddress, zigbeeNWK.SourceAddress)
		body += fmt.Sprintf("    Frame Control Field: 0x%04X, ", zigbeeNWK.FrameControl)
		body += fmt.Sprintf("Frame Type: %s, ", frameTypeStr)
		if zigbeeNWK.FrameControlInfo.DiscoverRoute == 0 && !zigbeeNWK.FrameControlInfo.Security {
			body += fmt.Sprintf("Discover Route: Suppress\n")
		}
		if zigbeeNWK.FrameControlInfo.DiscoverRoute == 0 && zigbeeNWK.FrameControlInfo.Security {
			body += fmt.Sprintf("Discover Route: Suppress, Security Data\n")
		}
		if zigbeeNWK.FrameControlInfo.DiscoverRoute != 0 && zigbeeNWK.FrameControlInfo.Security {
			body += fmt.Sprintf("Security Data\n")
		}
		body += fmt.Sprintf("        .... .... .... ..%02b = Frame Type: %s (0x%x)\n", zigbeeNWK.FrameControlInfo.FrameType, frameTypeStr, zigbeeNWK.FrameControlInfo.FrameType)
		body += fmt.Sprintf("        .... .... ..00 %02b.. = Protocol Version: %d\n", zigbeeNWK.FrameControlInfo.ProtocolVersion, zigbeeNWK.FrameControlInfo.ProtocolVersion)
		body += fmt.Sprintf("        .... .... %02b.. .... = Discover Route: %s (0x%x)\n", zigbeeNWK.FrameControlInfo.DiscoverRoute, discoverRouteStr, zigbeeNWK.FrameControlInfo.DiscoverRoute)
		body += fmt.Sprintf("        .... ...%d .... .... = Multicast: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.Multicast), zigbeeNWK.FrameControlInfo.Multicast)
		body += fmt.Sprintf("        .... ..%d. .... .... = Security: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.Security), zigbeeNWK.FrameControlInfo.Security)
		body += fmt.Sprintf("        .... .%d.. .... .... = Source Route: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.SourceRoute), zigbeeNWK.FrameControlInfo.SourceRoute)
		body += fmt.Sprintf("        .... %d... .... .... = Destination: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.Destination), zigbeeNWK.FrameControlInfo.Destination)
		body += fmt.Sprintf("        ...%d .... .... .... = Extended Source: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.ExtendedSource), zigbeeNWK.FrameControlInfo.ExtendedSource)
		body += fmt.Sprintf("        ..%d. .... .... .... = End Device Initiator: %t\n", cast.ToInt(zigbeeNWK.FrameControlInfo.EndDeviceInitiator), zigbeeNWK.FrameControlInfo.EndDeviceInitiator)
		body += fmt.Sprintf("    Destination: 0x%04X\n", zigbeeNWK.DestinationAddress)
		body += fmt.Sprintf("    Source: 0x%04X\n", zigbeeNWK.SourceAddress)
		body += fmt.Sprintf("    Radius: %d\n", zigbeeNWK.Radius)
		body += fmt.Sprintf("    Sequence Number: %d\n", zigbeeNWK.SequenceNumber)
	}
	if info.ZigbeeSecurityHeader != nil {
		zigbeeSec := info.ZigbeeSecurityHeader.(*gopacket_layers.ZigbeeSecurityHeader)
		body += fmt.Sprintf("    ZigBee Security Header\n")
		body += fmt.Sprintf("        Security Control Field: 0x%02X, ", zigbeeSec.SecurityControl)
		keyIdMap := map[uint8]string{0: "Reserved", 1: "Network Key", 2: "Key Transport Key", 3: "Key Load Key"}
		keyIdStr := keyIdMap[zigbeeSec.FrameControlInfo.KeyId]
		body += fmt.Sprintf("Key Id: %s, ", keyIdStr)
		if zigbeeSec.FrameControlInfo.ExtendedNonce {
			body += fmt.Sprintf("Extended Nonce\n")
		} else {
			body += "\n"
		}
		body += fmt.Sprintf("            .... .%03b = Security Level: 0x%x\n", zigbeeSec.FrameControlInfo.SecurityLevel, zigbeeSec.FrameControlInfo.SecurityLevel)
		body += fmt.Sprintf("            ...%X %b.. = Key Id: %s (0x%X)\n", zigbeeSec.FrameControlInfo.KeyId>>1, zigbeeSec.FrameControlInfo.KeyId&0x01, keyIdMap[zigbeeSec.FrameControlInfo.KeyId], zigbeeSec.FrameControlInfo.KeyId)
		body += fmt.Sprintf("            ..%d. .... = Extended Nonce: %t\n", (zigbeeSec.SecurityControl>>5)&0x01, zigbeeSec.FrameControlInfo.ExtendedNonce)
		body += fmt.Sprintf("            .%d.. .... = Require Verified Frame Counter: 0x%x\n", zigbeeSec.FrameControlInfo.RequireVerifiedFrameCounter, zigbeeSec.FrameControlInfo.RequireVerifiedFrameCounter)
		body += fmt.Sprintf("        Frame Counter: %d\n", zigbeeSec.FrameCounter)
		body += fmt.Sprintf("        Extended Source: %s\n", zigbeeSec.FormatExtendedSource())
		body += fmt.Sprintf("        Key Sequence Number: %d\n", zigbeeSec.KeySequenceNumber)
		body += fmt.Sprintf("        Message Integrity Code: %x\n", zigbeeSec.MessageIntegrityCode)
	}
	return body
}

func PrintBits(num uint16) string {
	str := ""
	// 从最高位开始，共 16 位
	for i := 15; i >= 0; i-- {
		// 计算当前位的值
		bit := (num >> i) & 1
		str += fmt.Sprintf("%d", bit)
		if i > 0 && i%4 == 0 {
			str += " "
		}
	}
	return str
}

func Parse(page, perPage uint64, path string) ([]PacketInfo, int64, error) {
	var packets []PacketInfo
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		return packets, 0, err
	}
	page = utils.If(page == 0, 1, page)
	perPage = utils.If(perPage == 0, 10, perPage)
	defer handle.Close()
	index, limitStart, limitEnd := uint64(0), (page-1)*perPage, ((page-1)*perPage)+perPage
	// 创建数据包源
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	// 循环读取数据包
	for packet := range packetSource.Packets() {
		index++
		if index <= limitStart || index > limitEnd {
			continue
		}
		packet.Data()
		pack := gopacket.NewPacket(packet.Data(), gopacket_layers.LayerTypeIEEE802154, gopacket.Default)
		packInfo := PacketInfo{
			Id:         index,
			Ieee802154: pack.Layer(gopacket_layers.LayerTypeIEEE802154),
			ZigbeeNWK:  pack.Layer(gopacket_layers.LayerTypeZigbeeNWK),
			//ZigbeeAPS:            pack.Layer(gopacket_layers.LayerTypeZigbeeAPS),
			//ZigbeeSecurityHeader: pack.Layer(gopacket_layers.LayerTypeZigbeeSecurityHeader),
		}
		packInfo.Raw = packInfo.ToString()
		packInfo.RawBytes = packet.Data()
		if packInfo.Ieee802154 == nil {
			packInfo.Raw = packet.Dump()
			packInfo.RawBytes = packet.Data()
		}
		packets = append(packets, packInfo)
	}
	return packets, cast.ToInt64(index), nil
}
