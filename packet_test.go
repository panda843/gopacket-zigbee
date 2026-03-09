package packet

import (
	"fmt"
	"testing"

	"github.com/spf13/cast"
)

// 定义 IEEE 802.15.4 层类型
func TestAA(t *testing.T) {
	list, _, _ := Parse(4, 10, "/Users/panda843/Downloads/led.pcap")
	for _, item := range list {
		fmt.Println(fmt.Sprintf("%+v", item.Ieee802154))
		fmt.Println(fmt.Sprintf("%+v", item.ToString()))
		fmt.Println(fmt.Sprintf("%+v", item.ZigbeeNWK))
		fmt.Println(fmt.Sprintf("%+v", item.ZigbeeSecurityHeader))
		fmt.Println(fmt.Sprintf("%+v", item.ZigbeeAPS))
		fmt.Println("-------------------------------------------------- " + cast.ToString(item.Id))
	}
	//if err != nil {
	//	t.Error(err)
	//	return
	//}
	//defer handle.Close()
	//// 创建数据包源
	//packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	//frameNumber := 1
	//// 记录上一帧的时间
	//var prevTime time.Time
	//// 循环读取数据包
	//for packet := range packetSource.Packets() {
	//	p := gopacket.NewPacket(packet.Data(), gopacket_layers.LayerTypeIEEE802154, gopacket.Default)
	//	if p != nil {
	//		// 获取当前帧的时间
	//		currentTime := packet.Metadata().Timestamp
	//		// 计算时间差
	//		timeDelta := currentTime.Sub(prevTime).Seconds()
	//		prevTime = currentTime
	//
	//		fmt.Printf("Frame %d: %d bytes on wire (%d bits), %d bytes captured (%d bits)\n",
	//			frameNumber, len(packet.Data()), len(packet.Data())*8, len(packet.Data()), len(packet.Data())*8)
	//		//fmt.Printf("    Encapsulation type: IEEE 802.15.4 Wireless PAN (104)\n")
	//		fmt.Printf("    Arrival Time: %s\n", currentTime.Local().Format("Jan 02, 2006 15:04:05.000000000 MST"))
	//		fmt.Printf("    UTC Arrival Time: %s\n", currentTime.UTC().Format("Jan 02, 2006 15:04:05.000000000 MST"))
	//		fmt.Printf("    Epoch Arrival Time: %.9f\n", float64(currentTime.UnixNano())/1e9)
	//		//fmt.Printf("    [Time shift for this packet: 0.000000000 seconds]\n")
	//		fmt.Printf("    [Time delta from previous captured frame: %.9f seconds]\n", timeDelta)
	//		fmt.Printf("    [Time delta from previous displayed frame: %.9f seconds]\n", timeDelta)
	//		//fmt.Printf("    [Time since reference or first frame: %.9f seconds]\n", float64(currentTime.Sub(packetSource.FirstPacket().Metadata().Timestamp).Nanoseconds())/1e9)
	//		fmt.Printf("    Frame Number: %d\n", frameNumber)
	//		fmt.Printf("    Frame Length: %d bytes (%d bits)\n", len(packet.Data()), len(packet.Data())*8)
	//		fmt.Printf("    Capture Length: %d bytes (%d bits)\n", len(packet.Data()), len(packet.Data())*8)
	//		fmt.Printf("    [Frame is marked: False]\n")
	//		fmt.Printf("    [Frame is ignored: False]\n")
	//		fmt.Printf("    [Protocols in frame: wpan:zbee_nwk:data]\n")
	//
	//		// 解析 IEEE 802.15.4 层
	//		ieee802154Layer := p.Layer(gopacket_layers.LayerTypeIEEE802154)
	//		if ieee802154Layer != nil {
	//			if ieee802154, ok := ieee802154Layer.(*gopacket_layers.IEEE802154); ok {
	//				fmt.Printf("IEEE 802.15.4 Data, Src: 0x%04x, Dst: 0x%04x\n", ieee802154.SrcAddr, ieee802154.DestAddr)
	//				fmt.Printf("    Frame Control Field: 0x%04x, ", ieee802154.FrameControl)
	//				frameType := ieee802154.FrameControl & 0x0003
	//				securityEnabled := (ieee802154.FrameControl & 0x0004) >> 2
	//				framePending := (ieee802154.FrameControl & 0x0008) >> 3
	//				ackRequest := (ieee802154.FrameControl & 0x0010) >> 4
	//				panIDCompression := (ieee802154.FrameControl & 0x0020) >> 5
	//				destAddrMode := (ieee802154.FrameControl & 0x00C0) >> 6
	//				frameVersion := (ieee802154.FrameControl & 0x0300) >> 8
	//				srcAddrMode := (ieee802154.FrameControl & 0x0C00) >> 10
	//
	//				frameTypeStr := ""
	//				switch frameType {
	//				case 0:
	//					frameTypeStr = "Beacon"
	//				case 1:
	//					frameTypeStr = "Data"
	//				case 2:
	//					frameTypeStr = "Acknowledgment"
	//				case 3:
	//					frameTypeStr = "MAC Command"
	//				}
	//				fmt.Printf("Frame Type: %s, ", frameTypeStr)
	//				if ackRequest == 1 {
	//					fmt.Printf("Acknowledge Request, ")
	//				}
	//				if panIDCompression == 1 {
	//					fmt.Printf("PAN ID Compression, ")
	//				}
	//				destAddrModeStr := ""
	//				switch destAddrMode {
	//				case 0:
	//					destAddrModeStr = "No Address"
	//				case 2:
	//					destAddrModeStr = "Short/16-bit"
	//				case 3:
	//					destAddrModeStr = "Long/64-bit"
	//				}
	//				fmt.Printf("Destination Addressing Mode: %s, ", destAddrModeStr)
	//				frameVersionStr := ""
	//				switch frameVersion {
	//				case 0:
	//					frameVersionStr = "IEEE Std 802.15.4-2003"
	//				case 1:
	//					frameVersionStr = "IEEE Std 802.15.4-2006"
	//				}
	//				fmt.Printf("Frame Version: %s, ", frameVersionStr)
	//				srcAddrModeStr := ""
	//				switch srcAddrMode {
	//				case 0:
	//					srcAddrModeStr = "No Address"
	//				case 2:
	//					srcAddrModeStr = "Short/16-bit"
	//				case 3:
	//					srcAddrModeStr = "Long/64-bit"
	//				}
	//				fmt.Printf("Source Addressing Mode: %s\n", srcAddrModeStr)
	//
	//				fmt.Printf("        .... .... .... .%03b = Frame Type: %s (0x%x)\n", frameType, frameTypeStr, frameType)
	//				fmt.Printf("        .... .... .... %d... = Security Enabled: %v\n", securityEnabled, securityEnabled == 1)
	//				fmt.Printf("        .... .... ...%d .... = Frame Pending: %v\n", framePending, framePending == 1)
	//				fmt.Printf("        .... .... ..%d. .... = Acknowledge Request: %v\n", ackRequest, ackRequest == 1)
	//				fmt.Printf("        .... .... .%d.. .... = PAN ID Compression: %v\n", panIDCompression, panIDCompression == 1)
	//				fmt.Printf("        .... .... %d... .... = Reserved: False\n", (ieee802154.FrameControl&0x0040)>>6)
	//				fmt.Printf("        .... ...%d .... .... = Sequence Number Suppression: False\n", (ieee802154.FrameControl&0x0080)>>7)
	//				fmt.Printf("        .... ..%d. .... .... = Information Elements Present: False\n", (ieee802154.FrameControl&0x0100)>>8)
	//				fmt.Printf("        .... %02b.. .... .... = Destination Addressing Mode: %s (0x%x)\n", destAddrMode, destAddrModeStr, destAddrMode)
	//				fmt.Printf("        ..%02b .... .... .... = Frame Version: %s (%d)\n", frameVersion, frameVersionStr, frameVersion)
	//				fmt.Printf("        %02b.. .... .... .... = Source Addressing Mode: %s (0x%x)\n", srcAddrMode, srcAddrModeStr, srcAddrMode)
	//				fmt.Printf("    Sequence Number: %d\n", ieee802154.SequenceNumber)
	//				fmt.Printf("    Destination PAN: 0x%04x\n", ieee802154.DestPAN)
	//				fmt.Printf("    Destination: 0x%04x\n", ieee802154.DestAddr)
	//				fmt.Printf("    Source: 0x%04x\n", ieee802154.SrcAddr)
	//				fmt.Printf("    FCS: 0x%04x\n", ieee802154.FCS)
	//			}
	//		}
	//
	//		// 解析 Zigbee 网络层
	//		if zigbeeLayer := p.Layer(gopacket_layers.LayerTypeZigbeeNWK); zigbeeLayer != nil {
	//			zigbeeNWK, ok := zigbeeLayer.(*gopacket_layers.ZigbeeNWK)
	//			if ok {
	//				fmt.Printf("ZigBee Network Layer Data, Dst: 0x%04X, Src: 0x%04X\n", zigbeeNWK.DestinationAddress, zigbeeNWK.SourceAddress)
	//				fmt.Printf("    Frame Control Field: 0x%04X, ", zigbeeNWK.FrameControl)
	//				frameType := zigbeeNWK.FrameControl & 0x0003
	//				protocolVersion := (zigbeeNWK.FrameControl & 0x000C) >> 2
	//				discoverRoute := (zigbeeNWK.FrameControl & 0x0030) >> 4
	//				multicast := (zigbeeNWK.FrameControl & 0x0040) >> 6
	//				security := (zigbeeNWK.FrameControl & 0x0080) >> 7
	//				sourceRoute := (zigbeeNWK.FrameControl & 0x0100) >> 8
	//				destination := (zigbeeNWK.FrameControl & 0x0200) >> 9
	//				extendedSource := (zigbeeNWK.FrameControl & 0x0400) >> 10
	//				endDeviceInitiator := (zigbeeNWK.FrameControl & 0x0800) >> 11
	//
	//				frameTypeStr := ""
	//				switch frameType {
	//				case 0:
	//					frameTypeStr = "Data"
	//				case 1:
	//					frameTypeStr = "Command"
	//				case 2:
	//					frameTypeStr = "Inter-PAN"
	//				}
	//				fmt.Printf("Frame Type: %s, ", frameTypeStr)
	//				if discoverRoute == 0 {
	//					fmt.Printf("Discover Route: Suppress, ")
	//				}
	//				if security == 1 {
	//					fmt.Printf("Security Data\n")
	//				}
	//
	//				fmt.Printf("        .... .... .... ..%02b = Frame Type: %s (0x%x)\n", frameType, frameTypeStr, frameType)
	//				fmt.Printf("        .... .... ..%02b 10.. = Protocol Version: %d\n", protocolVersion, protocolVersion)
	//				fmt.Printf("        .... .... %02b.. .... = Discover Route: %s (0x%x)\n", discoverRoute, func() string {
	//					if discoverRoute == 0 {
	//						return "Suppress"
	//					}
	//					return "Enable"
	//				}(), discoverRoute)
	//				fmt.Printf("        .... ...%d .... .... = Multicast: %v\n", multicast, multicast == 1)
	//				fmt.Printf("        .... ..%d. .... .... = Security: %v\n", security, security == 1)
	//				fmt.Printf("        .... .%d.. .... .... = Source Route: %v\n", sourceRoute, sourceRoute == 1)
	//				fmt.Printf("        .... %d... .... .... = Destination: %v\n", destination, destination == 1)
	//				fmt.Printf("        ...%d .... .... .... = Extended Source: %v\n", extendedSource, extendedSource == 1)
	//				fmt.Printf("        ..%d. .... .... .... = End Device Initiator: %v\n", endDeviceInitiator, endDeviceInitiator == 1)
	//				fmt.Printf("    Destination: 0x%04X\n", zigbeeNWK.DestinationAddress)
	//				fmt.Printf("    Source: 0x%04X\n", zigbeeNWK.SourceAddress)
	//				fmt.Printf("    Radius: %d\n", zigbeeNWK.Radius)
	//				fmt.Printf("    Sequence Number: %d\n", zigbeeNWK.SequenceNumber)
	//
	//				// 解析 Zigbee 安全层
	//				if zigbeeSecLayer := p.Layer(gopacket_layers.LayerTypeZigbeeSecurityHeader); zigbeeSecLayer != nil {
	//					zigbeeSec, ok := zigbeeSecLayer.(*gopacket_layers.ZigbeeSecurityHeader)
	//					if ok {
	//						fmt.Printf("    ZigBee Security Header\n")
	//						fmt.Printf("        Security Control Field: 0x%02X, ", zigbeeSec.SecurityControl)
	//						securityLevel := zigbeeSec.SecurityControl & 0x07
	//						keyId := (zigbeeSec.SecurityControl & 0x30) >> 4
	//						extendedNonce := (zigbeeSec.SecurityControl & 0x40) >> 6
	//						requireVerifiedFrameCounter := (zigbeeSec.SecurityControl & 0x80) >> 7
	//
	//						keyIdStr := ""
	//						switch keyId {
	//						case 0:
	//							keyIdStr = "Key Transport Key"
	//						case 1:
	//							keyIdStr = "Network Key"
	//						case 2:
	//							keyIdStr = "Link Key"
	//						case 3:
	//							keyIdStr = "Master Key"
	//						}
	//						fmt.Printf("Key Id: %s, ", keyIdStr)
	//						if extendedNonce == 1 {
	//							fmt.Printf("Extended Nonce\n")
	//						}
	//
	//						fmt.Printf("            .... .%03b = Security Level: 0x%x\n", securityLevel, securityLevel)
	//						fmt.Printf("            ...%d 1... = Key Id: %s (0x%x)\n", keyId, keyIdStr, keyId)
	//						fmt.Printf("            ..%d. .... = Extended Nonce: %v\n", extendedNonce, extendedNonce == 1)
	//						fmt.Printf("            .%d.. .... = Require Verified Frame Counter: 0x%x\n", requireVerifiedFrameCounter, requireVerifiedFrameCounter)
	//						fmt.Printf("        Frame Counter: %d\n", zigbeeSec.FrameCounter)
	//						fmt.Printf("        Extended Source: %x\n", zigbeeSec.ExtendedSource)
	//						fmt.Printf("        Key Sequence Number: %d\n", zigbeeSec.KeySequenceNumber)
	//						fmt.Printf("        Message Integrity Code: %x\n", zigbeeSec.MessageIntegrityCode)
	//					}
	//				}
	//
	//				// 解析 Zigbee 应用层
	//				if zigbeeAPSLayer := p.Layer(gopacket_layers.LayerTypeZigbeeAPS); zigbeeAPSLayer != nil {
	//					zigbeeAPS, ok := zigbeeAPSLayer.(*gopacket_layers.ZigbeeAPS)
	//					if ok {
	//						fmt.Printf("Zigbee Application Support Protocol:\n")
	//						fmt.Printf("    Frame Control: 0x%02X\n", zigbeeAPS.FrameControl)
	//						frameType := zigbeeAPS.FrameControl & 0x03
	//						deliveryMode := (zigbeeAPS.FrameControl & 0x0C) >> 2
	//						ackPolicy := (zigbeeAPS.FrameControl & 0x10) >> 4
	//						securityEnabled := (zigbeeAPS.FrameControl & 0x20) >> 5
	//						apsFrameVersion := (zigbeeAPS.FrameControl & 0xC0) >> 6
	//						frameTypeStr := ""
	//						switch frameType {
	//						case 0:
	//							frameTypeStr = "Data"
	//						case 1:
	//							frameTypeStr = "Command"
	//						case 2:
	//							frameTypeStr = "Acknowledgement"
	//						case 3:
	//							frameTypeStr = "MAC Command"
	//						}
	//						fmt.Printf("    Frame Type: %s, ", frameTypeStr)
	//						if securityEnabled == 1 {
	//							fmt.Printf("Security Enabled\n")
	//						}
	//						fmt.Println("")
	//						fmt.Printf("       ..............%02b = Frame Type: %s (0x%x)\n", frameType, frameTypeStr, frameType)
	//						fmt.Printf("      ............%02b 10.. = Delivery Mode: %d\n", deliveryMode, deliveryMode)
	//						fmt.Printf("      ........ %02b...... = Acknowledgement Policy: %d\n", ackPolicy, ackPolicy)
	//						fmt.Printf("      .......%d........ = Security Enabled: %v\n", securityEnabled, securityEnabled == 1)
	//						fmt.Printf("     .... %02b.......... = APS Frame Version: %d\n", apsFrameVersion, apsFrameVersion)
	//					}
	//				}
	//			}
	//		}
	//	}
	//	frameNumber++
	//	fmt.Println("----------------------------------------------------------")
	//}
}
