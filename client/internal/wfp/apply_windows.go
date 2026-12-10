package wfp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 我们自己的 provider、子层（标识写死在代码里，D5）：子层权重 0xFFFF，同 WireGuard、mihomo。
// provider 和子层都是 persistent：persistent 的规则只能引用同一个 provider 的 persistent 对象（D5）；Z9b 的 K 组是静态的，
// 引用 persistent 的子层是允许的。
var (
	ProviderKey = windows.GUID{Data1: 0x49ef5948, Data2: 0x5f49, Data3: 0x416c, Data4: [8]byte{0xa8, 0x25, 0x4b, 0xdc, 0x72, 0x13, 0x9f, 0xd6}}
	SublayerKey = windows.GUID{Data1: 0x75da054c, Data2: 0x7411, Data3: 0x4af6, Data4: [8]byte{0xab, 0x71, 0xf2, 0x79, 0x34, 0x68, 0xa6, 0xc6}}
)

// FWPM_CONDITION_INTERFACE_TYPE（fwpmu.h）：本机网卡的 IANA 类型，ALE 两层均支持。
var cFWPM_CONDITION_INTERFACE_TYPE = windows.GUID{Data1: 0xdaf8cd14, Data2: 0xe09e, Data3: 0x4c93, Data4: [8]byte{0xa5, 0xae, 0xc5, 0xc1, 0x3b, 0x73, 0xff, 0xca}}

// 转发那两层和它们认的两个条件（fwpmu.h；上机时 netsh 读出的层名、条件名核过对得上）。
var (
	cFWPM_LAYER_IPFORWARD_V4               = windows.GUID{Data1: 0xa82acc24, Data2: 0x4ee1, Data3: 0x4ee1, Data4: [8]byte{0xb4, 0x65, 0xfd, 0x1d, 0x25, 0xcb, 0x10, 0xa4}}
	cFWPM_LAYER_IPFORWARD_V6               = windows.GUID{Data1: 0x7b964818, Data2: 0x19c7, Data3: 0x493a, Data4: [8]byte{0xb7, 0x1f, 0x83, 0x2c, 0x36, 0x84, 0xd2, 0x8c}}
	cFWPM_CONDITION_IP_DESTINATION_ADDRESS = windows.GUID{Data1: 0x2d79133b, Data2: 0xb390, Data3: 0x45c6, Data4: [8]byte{0x86, 0x99, 0xac, 0xac, 0xea, 0xaf, 0xed, 0x33}}
	// FWPM_CONDITION_IP_SOURCE_ADDRESS（fwpmu.h；Z9b 的 G2 用，上机时 netsh 读出的条件名核过）
	cFWPM_CONDITION_IP_SOURCE_ADDRESS = windows.GUID{Data1: 0xae96897e, Data2: 0x2e94, Data3: 0x4bc9, Data4: [8]byte{0xb3, 0x13, 0xb2, 0x7e, 0xe8, 0x0e, 0x57, 0x4d}}
	// FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE、FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE（fwpmu.h；Z9b 审查第 6 问：K2 只放真从隧道网卡
	// 出去、进来的。上机时 netsh 读出的条件名核过）
	cFWPM_CONDITION_NEXTHOP_INTERFACE_TYPE = windows.GUID{Data1: 0x97537c6c, Data2: 0xd9a3, Data3: 0x4767, Data4: [8]byte{0xa3, 0x81, 0xe9, 0x42, 0x67, 0x5c, 0xd9, 0x20}}
	cFWPM_CONDITION_ARRIVAL_INTERFACE_TYPE = windows.GUID{Data1: 0x89f990de, Data2: 0xe798, Data3: 0x4e6d, Data4: [8]byte{0xab, 0x76, 0x7c, 0x95, 0x58, 0x29, 0x2e, 0x6f}}
	cFWPM_CONDITION_IP_FORWARD_INTERFACE   = windows.GUID{Data1: 0x1076b8a5, Data2: 0x6323, Data3: 0x4c5e, Data4: [8]byte{0x98, 0x10, 0xe8, 0xd3, 0xfc, 0x9e, 0x61, 0x36}}
)

// 几个 FWP 错误码（fwpmu.h）。
const (
	errFilterNotFound   = syscall.Errno(0x80320003)
	errProviderNotFound = syscall.Errno(0x80320005)
	errSublayerNotFound = syscall.Errno(0x80320007)
	errAlreadyExists    = syscall.Errno(0x80320009)
)

const cFWPM_PROVIDER_FLAG_PERSISTENT = 0x1

var (
	procFwpmFilterDeleteById0        = modfwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnumHandle0  = modfwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = modfwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = modfwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmSubLayerDeleteByKey0     = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmProviderDeleteByKey0     = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")

	procFwpmSubLayerCreateEnumHandle0  = modfwpuclnt.NewProc("FwpmSubLayerCreateEnumHandle0")
	procFwpmSubLayerEnum0              = modfwpuclnt.NewProc("FwpmSubLayerEnum0")
	procFwpmSubLayerDestroyEnumHandle0 = modfwpuclnt.NewProc("FwpmSubLayerDestroyEnumHandle0")
)

func call(p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(p.Addr(), args...)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// FWPM_FILTER_ENUM_TEMPLATE0（64 位布局，自然对齐）。
type wtFwpmFilterEnumTemplate0 struct {
	providerKey             *windows.GUID
	layerKey                windows.GUID
	enumType                uint32 // FWP_FILTER_ENUM_OVERLAPPING = 1
	flags                   uint32
	providerContextTemplate uintptr
	numFilterConditions     uint32
	filterCondition         uintptr
	actionMask              uint32
	calloutKey              *windows.GUID
}

// layerKeys 要覆盖 Layers 的每一层（枚举、撤规则按它走；init 里核）。
var layerKeys = map[Layer]windows.GUID{
	ConnectV4: cFWPM_LAYER_ALE_AUTH_CONNECT_V4, ConnectV6: cFWPM_LAYER_ALE_AUTH_CONNECT_V6,
	RecvAcceptV4: cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, RecvAcceptV6: cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
	ForwardV4: cFWPM_LAYER_IPFORWARD_V4, ForwardV6: cFWPM_LAYER_IPFORWARD_V6,
}

func init() {
	for _, l := range Layers {
		if _, ok := layerKeys[l]; !ok {
			panic("wfp：层 " + l.String() + " 没有 GUID")
		}
	}
}

// Engine 是一个开着的 WFP 会话（不是 dynamic：会话关了规则照留，W5）。
type Engine struct{ h uintptr }

// TxnWaitTimeout 是会话等别人的写事务最多等多久（FWPM_SESSION0.txnWaitTimeoutInMSec，Z9c：主线 11-19 加）。不设是一直等：
// 客户端线上机拿 z9lab wfphold 占住写事务，交 LUID 等了 4 分钟，BFE 卡住时 Runner 那一步跟着卡。到点 BFE 回
// FWP_E_TIMEOUT，调用方照「写失败」那条路走（Keeper 留旧的、SetP2P 记 stale 下次再交）。比 Keeper 5 秒一轮长，不会自己顶自己。
const TxnWaitTimeout = 15 * time.Second

func newSession() wtFwpmSession0 {
	return wtFwpmSession0{txnWaitTimeoutInMSec: uint32(TxnWaitTimeout / time.Millisecond)}
}

// Open 开会话。要管理员或 SYSTEM。
func Open() (*Engine, error) {
	s := newSession()
	var h uintptr
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &s, unsafe.Pointer(&h)); err != nil {
		return nil, fmt.Errorf("开不了 WFP 会话（BFE 服务在跑吗）：%w", err)
	}
	return &Engine{h: h}, nil
}

// Close 关会话。
func (e *Engine) Close() { fwpmEngineClose0(e.h) }

func (e *Engine) txn(f func() error) error {
	if err := fwpmTransactionBegin0(e.h, 0); err != nil {
		return err
	}
	if err := f(); err != nil {
		fwpmTransactionAbort0(e.h)
		return err
	}
	if err := fwpmTransactionCommit0(e.h); err != nil {
		fwpmTransactionAbort0(e.h)
		return err
	}
	return nil
}

func display(name string) wtFwpmDisplayData0 { return displayDesc(name, DescPrefix) }

func displayDesc(name, desc string) wtFwpmDisplayData0 {
	p, _ := windows.UTF16PtrFromString(name)
	d, _ := windows.UTF16PtrFromString(desc)
	return wtFwpmDisplayData0{name: p, description: d}
}

// ensureBase 建 provider（关联服务名：BFE 开机时只加关联了自动启动服务的 persistent 规则，D5）和子层，已经有了不算错。
func (e *Engine) ensureBase(service string) error {
	svc, err := windows.UTF16PtrFromString(service)
	if err != nil {
		return err
	}
	pk, sk := ProviderKey, SublayerKey
	prov := wtFwpmProvider0{providerKey: pk, displayData: display("MoonSage"), flags: cFWPM_PROVIDER_FLAG_PERSISTENT, serviceName: svc}
	if err := fwpmProviderAdd0(e.h, &prov, 0); err != nil && !errors.Is(err, errAlreadyExists) {
		return fmt.Errorf("建 WFP provider：%w", err)
	}
	sub := wtFwpmSublayer0{subLayerKey: sk, displayData: display("MoonSage"), flags: cFWPM_SUBLAYER_FLAG_PERSISTENT,
		providerKey: &pk, weight: 0xFFFF}
	if err := fwpmSubLayerAdd0(e.h, &sub, 0); err != nil && !errors.Is(err, errAlreadyExists) {
		return fmt.Errorf("建 WFP 子层：%w", err)
	}
	runtime.KeepAlive(svc)
	return nil
}

// List 枚举我们 provider 在 Layers 每一层里的规则。
func (e *Engine) List() ([]Installed, error) {
	var out []Installed
	pk := ProviderKey
	for _, l := range Layers {
		lk := layerKeys[l]
		tpl := wtFwpmFilterEnumTemplate0{providerKey: &pk, layerKey: lk, enumType: 1, actionMask: 0xFFFFFFFF}
		var eh windows.Handle
		if err := call(procFwpmFilterCreateEnumHandle0, e.h, uintptr(unsafe.Pointer(&tpl)), uintptr(unsafe.Pointer(&eh))); err != nil {
			return nil, fmt.Errorf("枚举 WFP 规则：%w", err)
		}
		for {
			var entries **wtFwpmFilter0
			var n uint32
			if err := call(procFwpmFilterEnum0, e.h, uintptr(eh), 64, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); err != nil {
				call(procFwpmFilterDestroyEnumHandle0, e.h, uintptr(eh))
				return nil, fmt.Errorf("枚举 WFP 规则：%w", err)
			}
			if n > 0 {
				for _, f := range unsafe.Slice(entries, n) {
					it := Installed{ID: f.filterID, Persistent: f.flags&cFWPM_FILTER_FLAG_PERSISTENT != 0, Layer: l}
					if f.displayData.name != nil {
						it.Name = windows.UTF16PtrToString(f.displayData.name)
					}
					if f.displayData.description != nil {
						it.Desc = windows.UTF16PtrToString(f.displayData.description)
					}
					if f.weight._type == cFWP_UINT8 {
						it.Weight = uint8(f.weight.value)
					}
					out = append(out, it)
				}
			}
			if entries != nil {
				fwpmFreeMemory0(unsafe.Pointer(&entries))
			}
			if n < 64 {
				break
			}
		}
		call(procFwpmFilterDestroyEnumHandle0, e.h, uintptr(eh))
		runtime.KeepAlive(&tpl)
	}
	return out, nil
}

// SubLayers 枚举全部子层（不只我们的）：名字、权重、是不是我们的（Z9e：doctor 报排位）。
func (e *Engine) SubLayers() ([]SubLayer, error) {
	var eh windows.Handle
	if err := call(procFwpmSubLayerCreateEnumHandle0, e.h, 0, uintptr(unsafe.Pointer(&eh))); err != nil {
		return nil, fmt.Errorf("枚举 WFP 子层：%w", err)
	}
	defer call(procFwpmSubLayerDestroyEnumHandle0, e.h, uintptr(eh))
	out := []SubLayer{}
	for {
		var entries **wtFwpmSublayer0
		var n uint32
		if err := call(procFwpmSubLayerEnum0, e.h, uintptr(eh), 64, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); err != nil {
			return nil, fmt.Errorf("枚举 WFP 子层：%w", err)
		}
		if n > 0 {
			for _, s := range unsafe.Slice(entries, n) {
				it := SubLayer{Weight: s.weight, Ours: s.subLayerKey == SublayerKey}
				if s.displayData.name != nil {
					it.Name = windows.UTF16PtrToString(s.displayData.name)
				}
				out = append(out, it)
			}
		}
		if entries != nil {
			fwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		if n < 64 {
			break
		}
	}
	return out, nil
}

// ourFilters：id → 是不是 persistent。
func (e *Engine) ourFilters() (map[uint64]bool, error) {
	l, err := e.List()
	if err != nil {
		return nil, err
	}
	out := map[uint64]bool{}
	for _, f := range l {
		out[f.ID] = f.Persistent
	}
	return out, nil
}

// replace 在一个事务里把我们子层里 persistent（或静态）的那一份换成 fs：按 Key 只删变了的、只加新的（PlanReplace）；另一份不动。
func (e *Engine) replace(service string, persistent bool, fs []Filter) error {
	if err := Check(fs); err != nil {
		return err
	}
	fs, err := ResolveAppIDs(fs) // 解出来的 AppID 进指纹：卷号变了，带 AppID 的那几条按 Key 会被重写（审查第三轮低 2）
	if err != nil {
		return err
	}
	for _, f := range fs {
		if f.Persistent != persistent {
			return fmt.Errorf("「%s」的寿命不对（这一份只换 persistent=%v 的）", f.Name, persistent)
		}
	}
	return e.txn(func() error {
		if err := e.ensureBase(service); err != nil {
			return err
		}
		old, err := e.List()
		if err != nil {
			return err
		}
		del, add := PlanReplace(old, persistent, fs) // 只删变了的、只加新的（审查第二轮中 1）
		for _, id := range del {
			if err := call(procFwpmFilterDeleteById0, e.h, uintptr(id)); err != nil && !errors.Is(err, errFilterNotFound) {
				return fmt.Errorf("删旧规则 %d：%w", id, err)
			}
		}
		fs = add
		for _, f := range fs {
			if err := e.add(f); err != nil {
				return fmt.Errorf("加规则「%s」（%s）：%w", f.Name, f.Layer, err)
			}
		}
		return nil
	})
}

// ReplaceBase 在一个事务里把我们子层里 persistent 的规则（G、S 两组）整份换成 fs：中间没有空档（D5，同 pf 整份替换 anchor）。
// 静态的（K 组）不动。service 是 provider 关联的服务名。
func (e *Engine) ReplaceBase(service string, fs []Filter) error { return e.replace(service, true, fs) }

// ReplaceStatic 在一个事务里把我们子层里静态的规则（断网保护的 K 组）整份换成 fs；persistent 的 G、S 两组不动。
// 子层、provider 没了（被 wfp-clear 撤过）就先建回来。fs 是空的就是只撤 K 组。
func (e *Engine) ReplaceStatic(service string, fs []Filter) error {
	return e.replace(service, false, fs)
}

// DeleteByID 删一条规则（z9lab 测「被人删了一条」用）。
func (e *Engine) DeleteByID(id uint64) error {
	return call(procFwpmFilterDeleteById0, e.h, uintptr(id))
}

// Count 是我们 provider 下 persistent、静态规则各几条（doctor、5 秒核对用）。
func (e *Engine) Count() (persistent, static int, err error) {
	m, err := e.ourFilters()
	for _, p := range m {
		if p {
			persistent++
		} else {
			static++
		}
	}
	return persistent, static, err
}

// Clear 撤掉我们 provider 下的全部规则，再删子层、provider（D7 第 2 步），一个事务。本来就没有不算错。
func (e *Engine) Clear() error {
	return e.txn(func() error {
		old, err := e.ourFilters()
		if err != nil {
			return err
		}
		for id := range old {
			if err := call(procFwpmFilterDeleteById0, e.h, uintptr(id)); err != nil && !errors.Is(err, errFilterNotFound) {
				return fmt.Errorf("删规则 %d：%w", id, err)
			}
		}
		sk, pk := SublayerKey, ProviderKey
		if err := call(procFwpmSubLayerDeleteByKey0, e.h, uintptr(unsafe.Pointer(&sk))); err != nil && !errors.Is(err, errSublayerNotFound) {
			return fmt.Errorf("删子层：%w", err)
		}
		if err := call(procFwpmProviderDeleteByKey0, e.h, uintptr(unsafe.Pointer(&pk))); err != nil && !errors.Is(err, errProviderNotFound) {
			return fmt.Errorf("删 provider：%w", err)
		}
		return nil
	})
}

// add 把一条 Filter 换成 FWPM_FILTER0 加进去。条件的值都在堆上，调用完 KeepAlive。
func (e *Engine) add(f Filter) error {
	var keep []any
	conds := make([]wtFwpmFilterCondition0, len(f.Conds))
	for i, c := range f.Conds {
		cv, k, err := condition(c)
		if err != nil {
			return err
		}
		conds[i] = cv
		keep = append(keep, k...)
	}
	pk := ProviderKey
	flt := wtFwpmFilter0{
		displayData: displayDesc(f.Name, f.Desc()),
		providerKey: &pk,
		layerKey:    layerKeys[f.Layer],
		subLayerKey: SublayerKey,
		weight:      filterWeight(f.Weight),
	}
	if len(conds) > 0 {
		flt.numFilterConditions = uint32(len(conds))
		flt.filterCondition = &conds[0]
	}
	switch f.Action {
	case Block:
		flt.action._type = cFWP_ACTION_BLOCK
	case Permit:
		flt.action._type = cFWP_ACTION_PERMIT
	case PermitHard:
		flt.action._type = cFWP_ACTION_PERMIT
		flt.flags |= cFWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
	}
	if f.Persistent {
		flt.flags |= cFWPM_FILTER_FLAG_PERSISTENT
	}
	var id uint64
	err := fwpmFilterAdd0(e.h, &flt, 0, &id)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(keep)
	return err
}

// condition 换一个条件；第二个返回值是要保活到调用完的东西（AppID 要调完 FwpmFreeMemory0，这里直接拷进 Go 内存）。
func condition(c Cond) (wtFwpmFilterCondition0, []any, error) {
	var out wtFwpmFilterCondition0
	switch c.Match {
	case Equal:
		out.matchType = cFWP_MATCH_EQUAL
	case NotEqual:
		out.matchType = cFWP_MATCH_NOT_EQUAL
	case NoneSet:
		out.matchType = cFWP_MATCH_FLAGS_NONE_SET
	case AllSet:
		out.matchType = cFWP_MATCH_FLAGS_ALL_SET
	default:
		return out, nil, fmt.Errorf("不认识的比法 %v", c.Match)
	}
	switch c.Field {
	case AppID:
		out.fieldKey = cFWPM_CONDITION_ALE_APP_ID
		b := c.appID // replace 前 ResolveAppIDs 填好的：加进去的和指纹里的是同一串
		if b == nil {
			var err error
			if b, err = appIDBytes(c.Path, c.Built); err != nil {
				return out, nil, fmt.Errorf("取 %s 的 AppID：%w", c.Path, err)
			}
		}
		blob := &wtFwpByteBlob{size: uint32(len(b)), data: &b[0]}
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_BYTE_BLOB_TYPE, value: uintptr(unsafe.Pointer(blob))}
		return out, []any{blob}, nil
	case UserID:
		out.fieldKey = cFWPM_CONDITION_ALE_USER_ID
		sd, err := windows.SecurityDescriptorFromString(c.SDDL)
		if err != nil {
			return out, nil, err
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())
		cp := append([]byte(nil), b...)
		blob := &wtFwpByteBlob{size: uint32(len(cp)), data: &cp[0]}
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_SECURITY_DESCRIPTOR_TYPE, value: uintptr(unsafe.Pointer(blob))}
		return out, []any{blob, cp}, nil
	case RemoteAddr, DestAddr, SourceAddr:
		out.fieldKey = cFWPM_CONDITION_IP_REMOTE_ADDRESS
		switch c.Field {
		case DestAddr:
			out.fieldKey = cFWPM_CONDITION_IP_DESTINATION_ADDRESS
		case SourceAddr:
			out.fieldKey = cFWPM_CONDITION_IP_SOURCE_ADDRESS
		}
		p := c.Prefix.Masked()
		if p.Addr().Is4() {
			a := p.Addr().As4()
			m := &wtFwpV4AddrAndMask{addr: binary.BigEndian.Uint32(a[:]), mask: ^uint32(0) << (32 - p.Bits())}
			if p.Bits() == 0 {
				m.mask = 0
			}
			out.conditionValue = wtFwpConditionValue0{_type: cFWP_V4_ADDR_MASK, value: uintptr(unsafe.Pointer(m))}
			return out, []any{m}, nil
		}
		m := &wtFwpV6AddrAndMask{addr: p.Addr().As16(), prefixLength: uint8(p.Bits())}
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_V6_ADDR_MASK, value: uintptr(unsafe.Pointer(m))}
		return out, []any{m}, nil
	case InterfaceType, NextHopIfType, ArrivalIfType:
		out.fieldKey = map[Field]windows.GUID{InterfaceType: cFWPM_CONDITION_INTERFACE_TYPE,
			NextHopIfType: cFWPM_CONDITION_NEXTHOP_INTERFACE_TYPE, ArrivalIfType: cFWPM_CONDITION_ARRIVAL_INTERFACE_TYPE}[c.Field]
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(uint32(c.Num))}
	case Flags:
		out.fieldKey = cFWPM_CONDITION_FLAGS
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT32, value: uintptr(uint32(c.Num))}
	case Protocol:
		out.fieldKey = cFWPM_CONDITION_IP_PROTOCOL
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT8, value: uintptr(uint8(c.Num))}
	case LocalPort, IcmpType:
		out.fieldKey = cFWPM_CONDITION_IP_LOCAL_PORT // ICMP 类型同一个 GUID（FWPM_CONDITION_ICMP_TYPE）
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(uint16(c.Num))}
	case RemotePort:
		out.fieldKey = cFWPM_CONDITION_IP_REMOTE_PORT
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT16, value: uintptr(uint16(c.Num))}
	case ForwardIface:
		out.fieldKey = cFWPM_CONDITION_IP_FORWARD_INTERFACE
		v := new(uint64)
		*v = c.Num
		out.conditionValue = wtFwpConditionValue0{_type: cFWP_UINT64, value: uintptr(unsafe.Pointer(v))}
		return out, []any{v}, nil
	default:
		return out, nil, fmt.Errorf("不认识的条件 %v", c.Field)
	}
	return out, nil, nil
}

// ResolveAppIDs 给带 AppID 条件的规则填上加的时候真正用的那串（appIDBytes），已经填过的不动；不改传进来的那份。
// 填了的进指纹（Cond.appID）。断网保护记「上次加的是哪份」（Key）也要用填过的这份，不然 5 秒一次的核对对不上。
func ResolveAppIDs(fs []Filter) ([]Filter, error) {
	out := make([]Filter, len(fs))
	for i, f := range fs {
		out[i] = f
		copied := false
		for j, c := range f.Conds {
			if c.Field != AppID || c.appID != nil {
				continue
			}
			b, err := appIDBytes(c.Path, c.Built)
			if err != nil {
				return nil, fmt.Errorf("「%s」取 %s 的 AppID：%w", f.Name, c.Path, err)
			}
			if !copied {
				out[i].Conds = append([]Cond(nil), f.Conds...)
				copied = true
			}
			out[i].Conds[j].appID = b
		}
	}
	return out, nil
}

// appIDBytes 把程序路径换成 WFP 的 AppID（\device\harddiskvolumeN\… 小写，UTF-16 带结尾的 0）。built 是只照路径拼、不碰文件
// （Cond.Built）。不然问系统；文件不在（K3 的内核要等特权服务装上才有）时系统那个函数报「找不到路径」，照同样的格式自己拼
// （BuildAppID）：不然整个事务加不上，K8 也跟着没了（Z9b 开工实测）。
func appIDBytes(path string, built bool) ([]byte, error) {
	if built {
		return BuildAppID(path)
	}
	b, err := SystemAppID(path)
	if err != nil && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) {
		return BuildAppID(path)
	}
	return b, err
}

// SystemAppID 是系统给的 AppID（文件得在），给 z9lab 和 BuildAppID 对拍用。
func SystemAppID(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var sys *wtFwpByteBlob
	if err := fwpmGetAppIdFromFileName0(p, unsafe.Pointer(&sys)); err != nil {
		return nil, err
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&sys))
	return append([]byte(nil), unsafe.Slice(sys.data, sys.size)...), nil
}

// BuildAppID 照系统的格式拼 AppID：盘符换成卷的设备名（QueryDosDevice），整串小写，UTF-16LE 带结尾的 0。只收盘符开头的完整路径。
func BuildAppID(path string) ([]byte, error) {
	if len(path) < 4 || path[1] != ':' || path[2] != '\\' {
		return nil, fmt.Errorf("要盘符开头的完整路径，不是 %q", path)
	}
	drive, err := windows.UTF16PtrFromString(path[:2])
	if err != nil {
		return nil, err
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.QueryDosDevice(drive, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return nil, fmt.Errorf("查 %s 的卷设备名：%v", path[:2], err)
	}
	dev := windows.UTF16ToString(buf[:n])
	u := windows.StringToUTF16(strings.ToLower(dev + path[2:]))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return b, nil
}

// filterWeight 同 wireguard-windows helpers.go：子层里的权重用 FWP_UINT8。
func filterWeight(weight uint8) wtFwpValue0 {
	return wtFwpValue0{_type: cFWP_UINT8, value: uintptr(weight)}
}
