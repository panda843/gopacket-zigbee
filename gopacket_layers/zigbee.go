package gopacket_layers

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/exp/slices"
)

// IEEE802154 帧控制字段相关常量
const (
	IEEE802154AddrModeShort = 0x02
	IEEE802154AddrModeLong  = 0x03
)

// 定义 IEEE 802.15.4 层类型
var LayerTypeIEEE802154 = gopacket.RegisterLayerType(
	195,
	gopacket.LayerTypeMetadata{
		Name:    "IEEE802154",
		Decoder: gopacket.DecodeFunc(DecodeIEEE802154),
	},
)

// IEEE802154 定义 IEEE 802.15.4 层结构体
type IEEE802154 struct {
	layers.BaseLayer
	CommandID        uint8                       `json:"command_id"`
	SequenceNumber   uint8                       `json:"sequence_number"`
	DestAddrLong     [8]byte                     `json:"dest_addr_long"`
	SrcAddrLong      [8]byte                     `json:"src_addr_long"`
	FrameControl     uint16                      `json:"frame_control"`
	DestPAN          uint16                      `json:"dest_pan"`
	SrcPAN           uint16                      `json:"src_pan"`
	DestAddr         uint16                      `json:"dest_addr"`
	SrcAddr          uint16                      `json:"src_addr"`
	FCS              uint16                      `json:"fcs"`
	FrameControlInfo *IEEE802154FrameControlInfo `json:"frame_control_info"`
}

// IEEE802154FrameControlInfo 用于存储解析后的帧控制字段信息
type IEEE802154FrameControlInfo struct {
	FrameType              uint8 `json:"frame_type"`
	SecurityEnabled        bool  `json:"security_enabled"`
	FramePending           bool  `json:"frame_pending"`
	AckRequest             bool  `json:"ack_request"`
	PANIDCompression       bool  `json:"panid_compression"`
	Reserved               bool  `json:"reserved"`
	SequenceNumSuppression bool  `json:"sequence_num_suppression"`
	InfoElementsPresent    bool  `json:"info_elements_present"`
	DstAddrMode            uint8 `json:"dst_addr_mode"`
	FrameVersion           uint8 `json:"frame_version"`
	SrcAddrMode            uint8 `json:"src_addr_mode"`
}

// FormatSrcAddrLong 格式化源长地址
func (i *IEEE802154) FormatSrcAddrLong() string {
	var parts []string
	for _, b := range i.SrcAddrLong {

		parts = append(parts, fmt.Sprintf("%02x", b))
	}
	slices.Reverse(parts)
	return strings.Join(parts, ":")
}

// FormatDestAddrLong 格式化源长地址
func (i *IEEE802154) FormatDestAddrLong() string {
	var parts []string
	for _, b := range i.DestAddrLong {
		parts = append(parts, fmt.Sprintf("%02x", b))
	}
	slices.Reverse(parts)
	return strings.Join(parts, ":")
}

// LayerType 返回该层的类型
func (i *IEEE802154) LayerType() gopacket.LayerType {
	return LayerTypeIEEE802154
}

// DecodeFromBytes 从字节切片中解码 IEEE 802.15.4 层
func (i *IEEE802154) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	startIndex := 0

	// 解析帧控制字段
	if len(data) < 2 {
		return fmt.Errorf("IEEE802154 packet too short for frame control field")
	}
	i.FrameControl = binary.LittleEndian.Uint16(data[:2])
	i.FrameControlInfo = i.parseFrameControl(i.FrameControl)
	startIndex += 2

	// 检查保留位
	if i.FrameControlInfo.Reserved {
		return fmt.Errorf("Reserved bit in frame control field is not set to 0")
	}

	// 解析序列号
	if len(data) < startIndex+1 {
		return fmt.Errorf("IEEE802154 packet too short for sequence number")
	}
	i.SequenceNumber = data[startIndex]
	startIndex += 1

	// 解析目的 PAN 和地址
	if i.FrameControlInfo.DstAddrMode != 0 {
		if len(data) < startIndex+2 {
			return fmt.Errorf("IEEE802154 packet too short for destination PAN")
		}
		i.DestPAN = binary.LittleEndian.Uint16(data[startIndex : startIndex+2])
		startIndex += 2

		switch i.FrameControlInfo.DstAddrMode {
		case IEEE802154AddrModeShort:
			if len(data) < startIndex+2 {
				return fmt.Errorf("IEEE802154 packet too short for short destination address")
			}
			i.DestAddr = binary.LittleEndian.Uint16(data[startIndex : startIndex+2])
			startIndex += 2
		case IEEE802154AddrModeLong:
			if len(data) < startIndex+8 {
				return fmt.Errorf("IEEE802154 packet too short for long destination address")
			}
			copy(i.DestAddrLong[:], data[startIndex:startIndex+8])
			startIndex += 8
		default:
			return fmt.Errorf("invalid destination address mode: %d", i.FrameControlInfo.DstAddrMode)
		}
	}

	// 解析源地址
	if i.FrameControlInfo.SrcAddrMode != 0 {
		switch i.FrameControlInfo.SrcAddrMode {
		case IEEE802154AddrModeShort:
			if len(data) < startIndex+2 {
				return fmt.Errorf("IEEE802154 packet too short for short source address")
			}
			i.SrcAddr = binary.LittleEndian.Uint16(data[startIndex : startIndex+2])
			startIndex += 2
		case IEEE802154AddrModeLong:
			if len(data) < startIndex+8 {
				return fmt.Errorf("IEEE802154 packet too short for long source address")
			}
			copy(i.SrcAddrLong[:], data[startIndex:startIndex+8])
			startIndex += 8
		default:
			return fmt.Errorf("invalid source address mode: %d", i.FrameControlInfo.SrcAddrMode)
		}
	}

	// 根据帧类型进行不同处理
	switch i.FrameControlInfo.FrameType {
	case 0x03: // 命令帧
		if len(data) < startIndex+1 {
			return fmt.Errorf("IEEE802154 command packet too short for command identifier")
		}
		i.CommandID = data[startIndex]
		startIndex += 1
	// 可以根据需要添加其他帧类型的处理逻辑
	default:
		// 目前对其他帧类型不做额外处理
	}
	// 解析帧校验序列 (FCS)
	if len(data) < startIndex+2 {
		return fmt.Errorf("IEEE802154 packet too short for FCS")
	}
	i.FCS = binary.LittleEndian.Uint16(data[len(data)-2:])
	// 设置 BaseLayer 的内容和有效负载
	i.BaseLayer = layers.BaseLayer{
		Contents: data,
		Payload:  data[startIndex:],
	}

	return nil
}

// parseFrameControl 解析帧控制字段并返回解析信息
func (i *IEEE802154) parseFrameControl(frameControl uint16) *IEEE802154FrameControlInfo {
	return &IEEE802154FrameControlInfo{
		FrameType:              uint8(frameControl & 0x0007),
		SecurityEnabled:        (frameControl & 0x0008) != 0,
		FramePending:           (frameControl & 0x0010) != 0,
		AckRequest:             (frameControl & 0x0020) != 0,
		PANIDCompression:       (frameControl & 0x0040) != 0,
		Reserved:               (frameControl & 0x0080) != 0, // 保留位必须为 0
		SequenceNumSuppression: (frameControl & 0x0100) != 0,
		InfoElementsPresent:    (frameControl & 0x0200) != 0,
		DstAddrMode:            uint8((frameControl >> 10) & 0x03),
		FrameVersion:           uint8((frameControl >> 12) & 0x03),
		SrcAddrMode:            uint8((frameControl >> 14) & 0x03),
	}
}

// CanDecode 表示该层可以解码的类型
func (i *IEEE802154) CanDecode() gopacket.LayerClass {
	return LayerTypeIEEE802154
}

// NextLayerType 为 IEEE 802.15.4 结构体添加 NextLayerType 方法
func (z *IEEE802154) NextLayerType() gopacket.LayerType {
	return LayerTypeZigbeeNWK
}

// DecodeIEEE802154 解码 IEEE 802.15.4 层
func DecodeIEEE802154(data []byte, p gopacket.PacketBuilder) error {
	ieee802154 := &IEEE802154{}
	err := ieee802154.DecodeFromBytes(data, p)
	if err != nil {
		return err
	}
	p.AddLayer(ieee802154)
	return p.NextDecoder(ieee802154.NextLayerType())
}

// ZigbeeMAC 表示 Zigbee MAC 层
type ZigbeeMAC struct {
	layers.BaseLayer
	FrameControl       uint16 `json:"frame_control"`
	SequenceNumber     uint8  `json:"sequence_number"`
	DestinationPANID   uint16 `json:"destination_panid"`
	DestinationAddress uint16 `json:"destination_address"`
	SourcePANID        uint16 `json:"source_panid"`
	SourceAddress      uint16 `json:"source_address"`
}

// LayerTypeZigbeeMAC 注册 ZigbeeMAC 层
var (
	LayerTypeZigbeeMAC = gopacket.RegisterLayerType(
		201,
		gopacket.LayerTypeMetadata{
			Name: "ZigbeeMAC",
			Decoder: gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error {
				zigbeeMAC := &ZigbeeMAC{}
				err := zigbeeMAC.DecodeFromBytes(data, p)
				if err != nil {
					return err
				}
				p.AddLayer(zigbeeMAC)
				return p.NextDecoder(zigbeeMAC.NextLayerType())
			}),
		},
	)
	// LayerTypeZigbeeNWK 注册 Zigbee 网络层
	LayerTypeZigbeeNWK = gopacket.RegisterLayerType(
		202,
		gopacket.LayerTypeMetadata{
			Name: "ZigbeeNWK",
			Decoder: gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error {
				zigbeeNWK := &ZigbeeNWK{}
				err := zigbeeNWK.DecodeFromBytes(data, p)
				if err != nil {
					return err
				}
				p.AddLayer(zigbeeNWK)
				return p.NextDecoder(gopacket.LayerTypePayload)
			}),
		},
	)
	// LayerTypeZigbeeSecurityHeader 注册 Zigbee 安全层
	LayerTypeZigbeeSecurityHeader = gopacket.RegisterLayerType(
		203,
		gopacket.LayerTypeMetadata{
			Name: "ZigbeeSecurityHeader",
			Decoder: gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error {
				zigbeeSec := &ZigbeeSecurityHeader{}
				err := zigbeeSec.DecodeFromBytes(data, p)
				if err != nil {
					return err
				}
				p.AddLayer(zigbeeSec)
				return p.NextDecoder(zigbeeSec.NextLayerType())
			}),
		},
	)
	LayerTypeZigbeeAPS = gopacket.RegisterLayerType(
		204,
		gopacket.LayerTypeMetadata{
			Name: "ZigbeeAPS",
			Decoder: gopacket.DecodeFunc(func(data []byte, p gopacket.PacketBuilder) error {
				zigbeeAPS := &ZigbeeAPS{}
				err := zigbeeAPS.DecodeFromBytes(data, p)
				if err != nil {
					return err
				}
				p.AddLayer(zigbeeAPS)
				return p.NextDecoder(zigbeeAPS.NextLayerType())
			}),
		},
	)
)

// LayerType 返回 Zigbee MAC 层的类型
func (z *ZigbeeMAC) LayerType() gopacket.LayerType {
	return LayerTypeZigbeeMAC
}

// DecodeFromBytes 从字节切片解码 Zigbee MAC 层
func (z *ZigbeeMAC) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 12 {
		return fmt.Errorf("zigbee MAC layer data too short: %d bytes", len(data))
	}
	// Zigbee MAC 层的字段通常是小端字节序
	z.FrameControl = binary.LittleEndian.Uint16(data[0:2])
	z.SequenceNumber = data[2]
	z.DestinationPANID = binary.LittleEndian.Uint16(data[3:5])
	z.DestinationAddress = binary.LittleEndian.Uint16(data[5:7])
	z.SourcePANID = binary.LittleEndian.Uint16(data[7:9])
	z.SourceAddress = binary.LittleEndian.Uint16(data[9:11])
	z.BaseLayer = layers.BaseLayer{Contents: data[:11], Payload: data[11:]}
	return nil
}

// NextLayerType 为 ZigbeeMAC 结构体添加 NextLayerType 方法
func (z *ZigbeeMAC) NextLayerType() gopacket.LayerType {
	return LayerTypeZigbeeNWK
}

// ZigbeeNWK 表示 Zigbee 网络层
type ZigbeeNWK struct {
	layers.BaseLayer
	FrameControl       uint16                 `json:"frame_control"`
	DestinationAddress uint16                 `json:"destination_address"`
	SourceAddress      uint16                 `json:"source_address"`
	Radius             uint8                  `json:"radius"`
	SequenceNumber     uint8                  `json:"sequence_number"`
	FrameControlInfo   *ZigBeeNWKFrameControl `json:"frame_control_info"`
}

// ZigBeeNWKFrameControl 表示 ZigBee 网络层帧控制字段
type ZigBeeNWKFrameControl struct {
	FrameType          uint8
	ProtocolVersion    uint8
	DiscoverRoute      uint8
	Multicast          bool
	Security           bool
	SourceRoute        bool
	Destination        bool
	ExtendedSource     bool
	EndDeviceInitiator bool
}

// LayerType 返回 Zigbee 网络层的类型
func (z *ZigbeeNWK) LayerType() gopacket.LayerType {
	return LayerTypeZigbeeNWK
}

// parseZigBeeNetworkFrameControl 解析 ZigBee 网络层帧控制字段
func (z *ZigbeeNWK) parseZigBeeNetworkFrameControl(frameControl uint16) *ZigBeeNWKFrameControl {

	return &ZigBeeNWKFrameControl{
		FrameType:          uint8(frameControl & 0x0003),
		ProtocolVersion:    uint8((frameControl >> 2) & 0x0003),
		DiscoverRoute:      uint8((frameControl >> 4) & 0x0003),
		Multicast:          (frameControl & 0x0010) == 0x0010,
		Security:           (frameControl & 0x0008) == 0x0008,
		SourceRoute:        (frameControl & 0x0020) == 0x0020,
		Destination:        (frameControl & 0x0040) == 0x0040,
		ExtendedSource:     (frameControl & 0x0001) == 1,
		EndDeviceInitiator: (frameControl & 0x0100) == 0x0100,
	}
}

// DecodeFromBytes 从字节切片解码 Zigbee 网络层
func (z *ZigbeeNWK) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 6 {
		return fmt.Errorf("zigbee NWK layer data too short: %d bytes", len(data))
	}
	// Zigbee 网络层的字段通常是小端字节序
	z.FrameControl = binary.LittleEndian.Uint16(data[0:2])
	// 解析帧控制字段
	z.FrameControlInfo = z.parseZigBeeNetworkFrameControl(z.FrameControl)
	z.DestinationAddress = binary.LittleEndian.Uint16(data[2:4])
	z.SourceAddress = binary.LittleEndian.Uint16(data[4:6])
	if len(data) >= 7 {
		z.Radius = data[6]
	}
	if len(data) >= 8 {
		z.SequenceNumber = data[7]
	}
	z.BaseLayer = layers.BaseLayer{Contents: data, Payload: data[16:]}
	return nil
}

//// NextLayerType 为 ZigbeeNWK 结构体添加 NextLayerType 方法
//func (z *ZigbeeNWK) NextLayerType() gopacket.LayerType {
//	// 假设接下来可能是安全层
//	return LayerTypeZigbeeSecurityHeader
//}

// ZigbeeSecurityHeader 表示 Zigbee 安全层
type ZigbeeSecurityHeader struct {
	layers.BaseLayer
	SecurityControl      uint8                             `json:"security_control"`
	FrameCounter         uint32                            `json:"frame_counter"`
	ExtendedSource       [8]byte                           `json:"extended_source"`
	KeySequenceNumber    uint8                             `json:"key_sequence_number"`
	MessageIntegrityCode [4]byte                           `json:"message_integrity_code"`
	FrameControlInfo     *ZigBeeSecurityHeaderFrameControl `json:"frame_control_info"`
}

type ZigBeeSecurityHeaderFrameControl struct {
	SecurityLevel               uint8
	KeyId                       uint8
	ExtendedNonce               bool
	RequireVerifiedFrameCounter uint8
}

// FormatSrcAddrLong 格式化源长地址
func (z *ZigbeeSecurityHeader) FormatExtendedSource() string {
	var parts []string
	for _, b := range z.ExtendedSource {

		parts = append(parts, fmt.Sprintf("%02x", b))
	}
	slices.Reverse(parts)
	return strings.Join(parts, ":")
}

func (z *ZigbeeSecurityHeader) parseZigBeeSecurityHeaderFrameControl(SecurityControl uint8) *ZigBeeSecurityHeaderFrameControl {
	return &ZigBeeSecurityHeaderFrameControl{
		SecurityLevel:               SecurityControl & 0x07,
		KeyId:                       (SecurityControl >> 3) & 0x03,
		ExtendedNonce:               (SecurityControl & 0x20) != 0,
		RequireVerifiedFrameCounter: SecurityControl & 0x40,
	}
}

// LayerType 返回 Zigbee 安全层的类型
func (z *ZigbeeSecurityHeader) LayerType() gopacket.LayerType {
	return LayerTypeZigbeeSecurityHeader
}

// DecodeFromBytes 从字节切片解码 Zigbee 安全层
func (z *ZigbeeSecurityHeader) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 13 {
		return fmt.Errorf("zigbee Security Header layer data too short: %d bytes", len(data))
	}
	z.SecurityControl = data[0]
	z.FrameControlInfo = z.parseZigBeeSecurityHeaderFrameControl(z.SecurityControl)
	// Zigbee 安全层的 FrameCounter 是小端字节序
	z.FrameCounter = binary.LittleEndian.Uint32(data[1:5])
	copy(z.ExtendedSource[:], data[5:13])
	if len(data) >= 14 {
		z.KeySequenceNumber = data[13]
	}
	if len(data) >= 18 {
		copy(z.MessageIntegrityCode[:], data[20:24])
	}
	z.BaseLayer = layers.BaseLayer{Contents: data[:18], Payload: data[18:]}
	return nil
}

// NextLayerType 为 ZigbeeSecurityHeader 结构体添加 NextLayerType 方法
func (z *ZigbeeSecurityHeader) NextLayerType() gopacket.LayerType {
	return LayerTypeZigbeeAPS
}

// ZigbeeAPS 表示 Zigbee 应用层
type ZigbeeAPS struct {
	layers.BaseLayer
	FrameControl        uint8 `json:"frame_control"`
	DestinationEndpoint uint8 `json:"destination_endpoint"`
	SourceEndpoint      uint8 `json:"source_endpoint"`
}

// LayerType 返回 Zigbee 应用层的类型
func (z *ZigbeeAPS) LayerType() gopacket.LayerType {
	return LayerTypeZigbeeAPS
}

// DecodeFromBytes 从字节切片解码 Zigbee 应用层
func (z *ZigbeeAPS) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 3 {
		return fmt.Errorf("zigbee APS layer data too short: %d bytes", len(data))
	}
	z.FrameControl = data[0]
	z.DestinationEndpoint = data[1]
	z.SourceEndpoint = data[2]
	z.BaseLayer = layers.BaseLayer{Contents: data[:3], Payload: data[3:]}
	return nil
}

// NextLayerType 为 ZigbeeAPS 结构体添加 NextLayerType 方法
func (z *ZigbeeAPS) NextLayerType() gopacket.LayerType {
	return gopacket.LayerTypePayload
}
