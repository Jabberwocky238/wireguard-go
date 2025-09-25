# wireguard源码解析


## 目录分析

```markdown
├── conn/ 
├── device/ 
├── ratelimiter/ 
├── replay/ 
├── rwcancel/ 
├── tai64n/
├── tests/ 
├── tun/
├── format.go
├── go.mod
├── go.sum
├── LICENSE 
└── main.go
```

咱们先从目录下手，这里面核心的部分就三个，tun，device，conn，这三个模块构成了wireguard仅剩的抽象层，其他的部分都是高度耦合在一起的，能看出来这样做的目的是为了最大程度提升性能，并且对比wireguard-windows，就能发现这个作者很擅长写c风格的代码，导致go里面沿用了c的编程风格，以至于代码可读性较低（对于不擅长c的go程序员）。

```mermaid
flowchart TD
    A(Tunnel 隧道) <--> B[wg conn]
    B --> C[wg device]
    C --> D[wg tun]
    D --> E(OS 操作系统)
```

当wg启动后，数据流会遵循上图进行流动。

代码来自(main.go)

```go
// open TUN device (or use supplied fd)
tdev, err := func() (tun.Device, error) {
	tunFdStr := os.Getenv(ENV_WG_TUN_FD)
	if tunFdStr == "" {
		return tun.CreateTUN(interfaceName, device.DefaultMTU)
	}
	file := os.NewFile(uintptr(fd), "")
	return tun.CreateTUNFromFile(file, device.DefaultMTU)
}()
logger := device.NewLogger(
	logLevel,
	fmt.Sprintf("(%s) ", interfaceName),
)
device := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
```

+ 首先会开启一个tun设备（windows使用wintun实现，但这并没有在wireguard-windows里面采纳，windows项目内独立使用go语言重新实现了wintun接口，并且是不一样的实现）
+ 然后会打开一个bind，这是网络监听端口，因为是udp，所以端口可收可发，所以只需要一个端口就可以了（从这里就可以窥见一斑wireguard的高耦合，当然这是有原因的）。
+ 最后启动device，主要负责根据allowedIPs路由包裹，处理handshake，管理peers生命周期，还有最重要的，加密和解密。

请求流程如下：

```markdown
APP -> (OS，根据系统路由规则检测出口ip是否为wg段) -> [wg tun,接收OS发来的包] -> [wg device，判断去向ip是否allow，加密] -> [wg conn，发送给对应ip的peer] -> 网卡
```

响应流程如下：

```go
网卡 -> [wg conn] -> [wg device，解密，判断ip合法，给tun] -> [wg tun，写入OS] -> (OS，根据系统路由规则转发包裹到eth0) -> APP
```

本文会按照此分模块方法进行讲解，内部细节过多，而且我对wireguard的理解太浅，不可能覆盖完整，但我会尽最大努力解读。

## Bind

类似下面(main.go)：

```go
device := device.NewDevice(tun, conn.NewDefaultBind(), logger)
```

这个 `conn.NewDefaultBind()`是绑定了特定实现的，此模块有两个bind，一个是bind_windows（使用了winrio），一个是bind_std，这两个文件都有同样的函数叫 `NewDefaultBind`，但不会发生冲突，ide不会报错，这是一个golang小技巧。把平台判断放到编译时，可以减小最终二进制文件的大小。而不是傻傻的用 `runtime.GOOS`来判断。

```markdown
├── conn/
    ├── bindtest/
        ├── bindtest.go
    ├── winrio/
        ├── rio_windows.go
    ├── bind_windows.go
    └── bind_std.go
```

最终每一个bind接口都需要实现一个interface:

```go
// ReceiveFunc 从网络接收至少一个数据包并将其写入 packets 中。
// 成功读取时，它返回应该评估的 sizes、packets 和 endpoints 元素的数量。
// sizes 的某些元素可能为零，调用者应该忽略它们。
// 调用者必须传递长度大于或等于 packets 长度的 sizes 和 eps 切片。
// 这些长度不能超过关联的 Bind.BatchSize() 的长度。
type ReceiveFunc func(packets [][]byte, sizes []int, eps []Endpoint) (n int, err error)

// Bind 在端口上监听 IPv6 和 IPv4 UDP 流量。
//
// Bind 接口也可能是一个 PeekLookAtSocketFd 或 BindSocketToInterface，
// 这取决于平台特定的实现。
type Bind interface {
	// Open 将 Bind 置于给定端口上的监听状态，并报告实际绑定的端口。
	// 传递零会导致随机选择。
	// fns 是用于接收数据包的函数集合。
	Open(port uint16) (fns []ReceiveFunc, actualPort uint16, err error)

	// Close 关闭 Bind 监听器。
	// Open 返回的所有 fns 必须在调用 Close 后返回 net.ErrClosed。
	Close() error

	// SetMark 为通过此 Bind 发送的每个数据包设置标记。
	// 此标记作为套接字选项 SO_MARK 传递给内核。
	SetMark(mark uint32) error

	// Send 将一个或多个 bufs 中的数据包写入地址 ep。
	// bufs 的长度不能超过 BatchSize()。
	Send(bufs [][]byte, ep Endpoint) error

	// ParseEndpoint 从字符串创建新的端点。
	ParseEndpoint(s string) (Endpoint, error)

	// BatchSize 是传递给 ReceiveFuncs 的预期缓冲区数量，
	// 以及传递给 SendBatch 的最大预期数量。
	BatchSize() int
}

// BindSocketToInterface 由支持绑定到单个网络接口的 Bind 对象实现。
// 被 wireguard-windows 使用。
type BindSocketToInterface interface {
	BindSocketToInterface4(interfaceIndex uint32, blackhole bool) error
	BindSocketToInterface6(interfaceIndex uint32, blackhole bool) error
}

// PeekLookAtSocketFd 由支持查看其文件描述符的 Bind 对象实现。
// 被 wireguard-android 使用。
type PeekLookAtSocketFd interface {
	PeekLookAtSocketFd4() (fd int, err error)
	PeekLookAtSocketFd6() (fd int, err error)
}

// Endpoint 维护对等方的源/目标缓存。
//
//	dst: 对等方的远程地址（uapi 术语中的"端点"）
//	src: 发送到对等方的数据报的本地地址
type Endpoint interface {
	ClearSrc()           // 清除源地址
	SrcToString() string // 返回本地源地址 (ip:port)
	DstToString() string // 返回目标地址 (ip:port)
	DstToBytes() []byte  // 用于 mac2 cookie 计算
	DstIP() netip.Addr
	SrcIP() netip.Addr
}

var (
	ErrBindAlreadyOpen   = errors.New("bind is already open")
	ErrWrongEndpointType = errors.New("endpoint type does not correspond with bind type")
)
```

这基本上是conn/conn.go的所有内容，我之所以把这个文件几乎完整的贴出来，是因为让你感受一下这个项目为了性能做了多少牺牲。比如不同平台绑定不同的interface类型，从而很tricky的在平台特定代码处调用，这个操作就很违背接口存在的意义，作者似乎把interface当成了"interface.h"来用。

如果你看过一些interface的best practice，应该能记得interface的定义位置应当在使用者处，而非提供者处。此处显然违背了这一条，以至于我其实并不认为wireguard的源码很好读，但是他的c代码应该会很标准，因为整个行文逻辑甚至高性能处理都是按照c来的。

还有就是 `ReceiveFunc`的实现，我把源码粘过来：

```go
// ReceiveFunc 从网络接收至少一个数据包并将其写入 packets 中。
// 成功读取时，它返回应该评估的 sizes、packets 和 endpoints 元素的数量。
// sizes 的某些元素可能为零，调用者应该忽略它们。
// 调用者必须传递长度大于或等于 packets 长度的 sizes 和 eps 切片。
// 这些长度不能超过关联的 Bind.BatchSize() 的长度。
type ReceiveFunc func(packets [][]byte, sizes []int, eps []Endpoint) (n int, err error)

// Bind 在端口上监听 IPv6 和 IPv4 UDP 流量。
//
// Bind 接口也可能是一个 PeekLookAtSocketFd 或 BindSocketToInterface，
// 这取决于平台特定的实现。
type Bind interface {
	// Open 将 Bind 置于给定端口上的监听状态，并报告实际绑定的端口。
	// 传递零会导致随机选择。
	// fns 是用于接收数据包的函数集合。
	Open(port uint16) (fns []ReceiveFunc, actualPort uint16, err error)
}
```

很显然这“应该是”c语言。为什么这么说？一般golang不会把切片传进去当指针用....

还有就是 `fns []ReceiveFunc`这切片很耐人寻味，如果这是一个函数列表，请问他是依据什么生产列表的？咱们来看看std实现：（原谅我不删错误处理，因为这真的还挺有趣的）

```go

func (s *StdNetBind) Open(uport uint16) ([]ReceiveFunc, uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var err error
	var tries int

	if s.ipv4 != nil || s.ipv6 != nil {
		return nil, 0, ErrBindAlreadyOpen
	}

	// Attempt to open ipv4 and ipv6 listeners on the same port.
	// If uport is 0, we can retry on failure.
again: // 你TM认真的？用label？
	port := int(uport)
	var v4conn, v6conn *net.UDPConn
	var v4pc *ipv4.PacketConn
	var v6pc *ipv6.PacketConn

	v4conn, port, err = listenNet("udp4", port)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}

	// Listen on the same port as we're using for ipv4.
	v6conn, port, err = listenNet("udp6", port)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 100 {
		v4conn.Close()
		tries++
		goto again // 这他妈还是golang吗
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		v4conn.Close()
		return nil, 0, err
	}
	var fns []ReceiveFunc
	if v4conn != nil {
		s.ipv4TxOffload, s.ipv4RxOffload = supportsUDPOffload(v4conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v4pc = ipv4.NewPacketConn(v4conn)
			s.ipv4PC = v4pc
		}
		fns = append(fns, s.makeReceiveIPv4(v4pc, v4conn, s.ipv4RxOffload))
		s.ipv4 = v4conn
	}
	if v6conn != nil {
		s.ipv6TxOffload, s.ipv6RxOffload = supportsUDPOffload(v6conn)
		if runtime.GOOS == "linux" || runtime.GOOS == "android" {
			v6pc = ipv6.NewPacketConn(v6conn)
			s.ipv6PC = v6pc
		}
		fns = append(fns, s.makeReceiveIPv6(v6pc, v6conn, s.ipv6RxOffload))
		s.ipv6 = v6conn
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}

	return fns, uint16(port), nil
}
```

我把错误处理全删了，不影响阅读。此处可见返回值是receiveIPv4和receiveIPv6...就两个函数。

那么好，咱们知道了bind.Open返回值是rcvfns了，他就是两种接收器，一个是v4接收器，一个是v6接收器，现在咱们得看看device是这么用的了

```go
func (device *Device) BindUpdate() error {
	device.net.Lock()
	defer device.net.Unlock()

	// open new sockets
	if !device.isUp() {
		return nil
	}

	// bind to new port
	var err error
	var recvFns []conn.ReceiveFunc
	netc := &device.net

	recvFns, netc.port, err = netc.bind.Open(netc.port)
	netc.netlinkCancel, err = device.startRouteListener(netc.bind)

	// start receiving routines
	device.net.stopping.Add(len(recvFns))
	device.queue.decryption.wg.Add(len(recvFns)) // each RoutineReceiveIncoming goroutine writes to device.queue.decryption
	device.queue.handshake.wg.Add(len(recvFns))  // each RoutineReceiveIncoming goroutine writes to device.queue.handshake
	batchSize := netc.bind.BatchSize()
	for _, fn := range recvFns {
		go device.RoutineReceiveIncoming(batchSize, fn)
	}

	device.log.Verbosef("UDP bind has been updated")
	return nil
}
```

此处删掉了大量代码，首先回到咱们要找的recvFns，好家伙，原来是开了协程，那没事了。上面的都是啥呢？device.isUp？这什么操作？，而且你去看device.Up()的代码就会发现，他是一个状态机，这里的启动只是改状态而已。

```go
func (device *Device) Up() error {
	return device.changeState(deviceStateUp)
}

// changeState 尝试将设备状态更改为匹配 want。
func (device *Device) changeState(want deviceState) (err error) {
	device.state.Lock()
	defer device.state.Unlock()
	old := device.deviceState()
	if old == deviceStateClosed {
		// 一旦关闭，永远关闭
		return nil
	}
	switch want {
	case old:
		return nil
	case deviceStateUp:
		device.state.state.Store(uint32(deviceStateUp))
		err = device.upLocked()
		if err == nil {
			break
		}
		fallthrough // up 失败；将设备完全关闭
	case deviceStateDown:
		device.state.state.Store(uint32(deviceStateDown))
		errDown := device.downLocked()
		if err == nil {
			err = errDown
		}
	}
	return
}

// upLocked 尝试启动设备并报告是否成功。
// 调用者必须持有 device.state.mu 并负责更新 device.state.state。
func (device *Device) upLocked() error {
	device.BindUpdate()
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Start()
	}
	device.peers.RUnlock()
	return nil
}
```

这个巨大的状态切换装置保证了整个device的启动是安全的，但是可读性吗，反正没个几天是看不懂了。

然后你就会问了，这都到device了，那不得开始device小节？你别急，device过于巨大，这才不到1%...

## Device

此处我们发送流程为入口切入，看看device是如何桥接bind和tun的。

### Outbound

```go
// device/send.go

/* Outbound flow
 *
 * 1. TUN queue
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 * 此处根据注释，Outbound作用是处理tun离开电脑的数据包，并且Encryption过程跟outbound过程有关，所以下一步我们关注RoutineReadFromTUN和RoutineEncryption。
 *
 * The functions in this file occur (roughly) in the order in which the packets are processed.
 * 此文件中的函数（大致）按照处理数据包的顺序出现。
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * 如果该元素被插入到“加密队列”中，
 * the content is preceded by enough "junk" to contain the transport header
 * 内容前面有足够的“垃圾”来包含传输标头
 * (to allow the construction of transport messages in-place)
 * (允许在适当的位置构建传输消息)
 */

```

```go
func NewDevice(tunDevice tun.Device, bind conn.Bind, logger *Logger) *Device {
	device := new(Device)
	device.state.state.Store(uint32(deviceStateDown)) // 存储状态
	device.closed = make(chan struct{}) // 关闭管道
	device.log = logger // 1
	device.net.bind = bind // 2
	device.tun.device = tunDevice // 3
	mtu, err := device.tun.device.MTU()
	if err != nil {
		device.log.Errorf("Trouble determining MTU, assuming default: %v", err)
		mtu = DefaultMTU
	}
	device.tun.mtu.Store(int32(mtu)) // 我找不到这意义是什么

	device.rate.limiter.Init()

	// indexTable 和 keyMap 含义不同
	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
	device.indexTable.Init()

	device.PopulatePools()

	// create queues
	// 异步处理
	device.queue.handshake = newHandshakeQueue()
	device.queue.encryption = newOutboundQueue()
	device.queue.decryption = newInboundQueue()

	// start workers

	cpus := runtime.NumCPU()
	device.state.stopping.Wait()
	device.queue.encryption.wg.Add(cpus) // One for each RoutineHandshake
	for i := 0; i < cpus; i++ {
		go device.RoutineEncryption(i + 1)
		go device.RoutineDecryption(i + 1)
		go device.RoutineHandshake(i + 1)
	}

	device.state.stopping.Add(1)      // RoutineReadFromTUN
	device.queue.encryption.wg.Add(1) // RoutineReadFromTUN
	go device.RoutineReadFromTUN()
	go device.RoutineTUNEventReader()

	return device
}
```

三队列解析，我们只关注outbound部分
```go
// device/queueconstants_windows.go

package device

const (
	QueueStagedSize            = 128
	QueueOutboundSize          = 1024
	QueueInboundSize           = 1024
	QueueHandshakeSize         = 1024
	MaxSegmentSize             = 2048 - 32 // largest possible UDP datagram
	PreallocatedBuffersPerPool = 0         // Disable and allow for infinite memory growth
)
```

```go
// device/channels.go

// 出站队列是等待加密的队列出站元素通道。
// 出站队列通过其 wg 字段进行引用计数。
// 使用 newOutboundQueue 创建的 outboundQueue 拥有一个引用。
// 每个新增的写入器都必须调用 wg.Add(1)。
// 每个完成的写入器必须调用 wg.Done()。
// 当不再有新的写入器加入时，
// 调用 wg.Done 以移除初始引用。
// 当引用计数达到0时，队列的通道将被关闭。
type outboundQueue struct {
	c  chan *QueueOutboundElementsContainer
	wg sync.WaitGroup
}

func newOutboundQueue() *outboundQueue {
	q := &outboundQueue{
		c: make(chan *QueueOutboundElementsContainer, QueueOutboundSize),
	}
	q.wg.Add(1)
	go func() {
		q.wg.Wait()
		close(q.c)
	}()
	return q
}


type autodrainingOutboundQueue struct {
	c chan *QueueOutboundElementsContainer
}

// newAutodrainingOutboundQueue 返回一个通道，当该通道被垃圾回收时将被清空。
// 在难以管理通道生命周期的情况下，这种方法非常实用。
// 返回的通道必须保持开启状态。
// 发送方应通过其他方式（例如发送哨兵nil值）来通知关闭。
// 所有发送至通道的消息必须采用尽力而为的方式，因为可能没有接收者。
func newAutodrainingOutboundQueue(device *Device) *autodrainingOutboundQueue {
	q := &autodrainingOutboundQueue{
		c: make(chan *QueueOutboundElementsContainer, QueueOutboundSize),
	}
	runtime.SetFinalizer(q, device.flushOutboundQueue)
	return q
}

func (device *Device) flushOutboundQueue(q *autodrainingOutboundQueue) {
	for {
		select {
		case elemsContainer := <-q.c:
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				// 此处操作的是把数据报返回给对象池，此处看不懂是正常的
				// 后面还会出现这个操作，到时候再解释
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
		default:
			return
		}
	}
}
```

此处讲解`runtime.SetFinalizer(q, device.flushOutboundQueue)`的意义：

这个函数调用是 Go 语言中垃圾回收器（Garbage Collector）的终结器（Finalizer）机制，具体作用如下：

1. 自动资源清理机制

当 autodrainingOutboundQueue 对象 q 被垃圾回收器回收时，会自动调用 device.flushOutboundQueue 函数。这确保了即使程序没有显式清理队列，资源也会被自动释放。

这个函数会清空队列中剩余的所有数据包。将缓冲区、元素和容器归还给对象池（PutMessageBuffer、PutOutboundElement 等），防止内存泄漏。

2. 在 WireGuard 中的具体应用
在`device/peer.go`中可以看到，每个 Peer 都使用这种自动排空的队列：

```go
peer.queue.outbound = newAutodrainingOutboundQueue(device)
peer.queue.inbound = newAutodrainingInboundQueue(device)
```

当 Peer 对象被垃圾回收时，其队列会自动清空，确保：
+ 未处理的数据包被正确释放
+ 对象池中的资源被回收
+ 避免内存泄漏

```go
// device/send.go

type QueueOutboundElement struct {
	buffer  *[MaxMessageSize]byte // slice holding the packet data
	packet  []byte                // slice of "buffer" (always!)
	nonce   uint64                // nonce for encryption
	keypair *Keypair              // keypair for encryption
	peer    *Peer                 // related peer
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

func (device *Device) NewOutboundElement() *QueueOutboundElement {
	// 此处我们还不知道是谁在产生QueueOutboundElement，所以先不管
	elem := device.GetOutboundElement()
	elem.buffer = device.GetMessageBuffer()
	elem.nonce = 0
	// keypair and peer were cleared (if necessary) by clearPointers.
	return elem
}

//clearPointers清除包含指针的elem字段。
//这使得垃圾收集器的工作更轻松，并避免了不必要地意外保留其他对象。
//它还减少了在释放bug后使用可能造成的附带损害。
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = nil
	elem.packet = nil
	elem.keypair = nil
	elem.peer = nil
}
```


很好，炸裂的要来了。

```go
func (device *Device) RoutineReadFromTUN() {
	defer func() {
		device.log.Verbosef("Routine: TUN reader - stopped")
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.log.Verbosef("Routine: TUN reader - started")

	var (
		batchSize   = device.BatchSize()
		readErr     error
		// 此处生产指定数量的QueueOutboundElement
		elems       = make([]*QueueOutboundElement, batchSize) 
		bufs        = make([][]byte, batchSize) // 每次读入IP报的缓冲区数组
		elemsByPeer = make(map[*Peer]*QueueOutboundElementsContainer, batchSize)
		count       = 0
		sizes       = make([]int, batchSize)     // 每次读入IP报的大小
		offset      = MessageTransportHeaderSize // 传输头大小 16
	)

	for i := range elems {
		// 初始化OutboundElement，结构化数据
		elems[i] = device.NewOutboundElement()
		// 修改指针，使得bufs指向elems内部切片
		bufs[i] = elems[i].buffer[:]
	}

	defer func() {
		// 此处类似flushOutboundQueue，但是这里的操作是将缓冲区
		// 元素和容器归还给对象池（PutMessageBuffer、PutOutboundElement 等）
		// 防止内存泄漏。
		for _, elem := range elems {
			if elem != nil {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
		}
	}()

	for {
		// read packets
		// 每次读几个包是不确定的，count记录了切片的大小
		count, readErr = device.tun.device.Read(bufs, sizes, offset)
		for i := 0; i < count; i++ {
			if sizes[i] < 1 {
				continue
			}

			elem := elems[i]
			elem.packet = bufs[i][offset : offset+sizes[i]] // 包内容，左侧切掉头部，右侧截止到size

			// lookup peer
			var peer *Peer
			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				dst := elem.packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
				peer = device.allowedips.Lookup(dst)
				

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				dst := elem.packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
				peer = device.allowedips.Lookup(dst)

			default:
				device.log.Verbosef("Received packet with unknown IP version")
			// 此处直接把函数粘过来，便于理解
			// 可以看到全部都是用byte切片做查询的，性能极致，可读性0
			// func (table *AllowedIPs) Lookup(ip []byte) *Peer {
			// 	table.mutex.RLock()
			// 	defer table.mutex.RUnlock()
			// 	switch len(ip) {
			// 	case net.IPv6len:
			// 		return table.IPv6.lookup(ip)
			// 	case net.IPv4len:
			// 		return table.IPv4.lookup(ip)
			// 	default:
			// 		panic(errors.New("looking up unknown address type"))
			// 	}
			// }

			}

			if peer == nil {
				continue
			}
			// 此处尝试查找peer对应的缓冲区队列，找不到(!ok)就直接初始化
			// 本函数只会运行一个，所以不会冲突，不像加密解密协程会开启多个
			elemsForPeer, ok := elemsByPeer[peer]
			if !ok {
				// GetOutboundElementsContainer是pool的方法，从对象池取出
				// 类似Get和Put操作，是WaitPool对象池的函数
				// 相比于sync.Pool多实现了个，当对象池满时，Get会阻塞的机制
				elemsForPeer = device.GetOutboundElementsContainer()
				elemsByPeer[peer] = elemsForPeer
			}
			// 把包发给peer的队列里
			elemsForPeer.elems = append(elemsForPeer.elems, elem)
			// 把自己的队列清空，上面有相同操作
			elems[i] = device.NewOutboundElement()
			bufs[i] = elems[i].buffer[:]
		}

		for peer, elemsForPeer := range elemsByPeer {
			if peer.isRunning.Load() {
				// 函数末尾讲到这个的作用
				peer.StagePackets(elemsForPeer)
				peer.SendStagedPackets()
			} else {
				// flush缓冲区，此操作出现多次了
				for _, elem := range elemsForPeer.elems {
					device.PutMessageBuffer(elem.buffer)
					device.PutOutboundElement(elem)
				}
				device.PutOutboundElementsContainer(elemsForPeer)
			}
			// 删掉这个peer对应的elemsForPeer，因为全都flush完了，归还对象池
			delete(elemsByPeer, peer)
		}

		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

```

此处沾一下peer.StagePackets，这是 WireGuard 中一个关键的数据包暂存机制

+ 将待发送的数据包容器（QueueOutboundElementsContainer）暂存到 peer.queue.staged 通道中

+ 这个通道是一个有界缓冲区，大小为 QueueStagedSize（在 Windows 上为 128）

+ 当暂存队列已满时，函数会执行丢弃最旧数据包的策略

```go
func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
    for {
        select {
        case peer.queue.staged <- elems:  // 尝试放入新数据包
            return
        default:  // 队列已满，进入丢弃逻辑
        }
        select {
        case tooOld := <-peer.queue.staged:  // 取出最旧的数据包
            // 释放最旧数据包的资源
            for _, elem := range tooOld.elems {
                peer.device.PutMessageBuffer(elem.buffer)
                peer.device.PutOutboundElement(elem)
            }
            peer.device.PutOutboundElementsContainer(tooOld)
        default:
        }
    }
}
```

在 SendStagedPackets 函数中可以看到，暂存的数据包会在以下情况下被处理：

+ 当有有效的密钥对时
+ 当握手完成后
+ 当设备启动时

* 1. TUN queue
* 2. Routing (sequential)
* 3. Nonce assignment (sequential)
* 4. Encryption (parallel)
* 5. Transmission (sequential)

可以看到现在1和2都走完了，现在SendStagedPackets的职责是3，分配一个随机数，然后把包送入加密队列

```go
// device/send.go line 340
func (peer *Peer) SendStagedPackets() {
    if len(peer.queue.staged) == 0 || !peer.device.isUp() {
        return
    }
    
    keypair := peer.keypairs.Current()
    if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages {
        peer.SendHandshakeInitiation(false)  // 触发握手
        return
    }
    
	for {
		var elemsContainerOOO *QueueOutboundElementsContainer
		select {
		case elemsContainer := <-peer.queue.staged:
			i := 0
			for _, elem := range elemsContainer.elems {
				elem.peer = peer
				elem.nonce = keypair.sendNonce.Add(1) - 1
				// RejectAfterMessages = (1 << 64) - (1 << 13) - 1
				if elem.nonce >= RejectAfterMessages {
					// 此处实现的是顺序控制，说实话我也没看懂
					keypair.sendNonce.Store(RejectAfterMessages)
					if elemsContainerOOO == nil {
						elemsContainerOOO = peer.device.GetOutboundElementsContainer()
					}
					elemsContainerOOO.elems = append(elemsContainerOOO.elems, elem)
					continue
				} else {
					elemsContainer.elems[i] = elem
					i++
				}

				elem.keypair = keypair
			}
			elemsContainer.Lock()
			elemsContainer.elems = elemsContainer.elems[:i]

			if elemsContainerOOO != nil {
				peer.StagePackets(elemsContainerOOO) 
				// XXX: Out of order, but we can't front-load go chans
			}

			if len(elemsContainer.elems) == 0 {
				peer.device.PutOutboundElementsContainer(elemsContainer)
				goto top
			}

			// add to parallel and sequential queue
			if peer.isRunning.Load() {
				// 此处已经分配好了随机数，现在可以进入加密队列了
				peer.queue.outbound.c <- elemsContainer
				peer.device.queue.encryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					peer.device.PutMessageBuffer(elem.buffer)
					peer.device.PutOutboundElement(elem)
				}
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}

			if elemsContainerOOO != nil {
				goto top
			}
		default:
			return
		}
	}
}
```

此处粘一下细节，在如下代码里：
```go
peer.queue.outbound.c <- elemsContainer
peer.device.queue.encryption.c <- elemsContainer
```
elemsContainer被传给了两个chan，这会让人感觉这是竟态条件

```go
// device/send.go line 47
type QueueOutboundElement struct {
	buffer  *[MaxMessageSize]byte // slice holding the packet data
	packet  []byte                // slice of "buffer" (always!)
	nonce   uint64                // nonce for encryption
	keypair *Keypair              // keypair for encryption
	peer    *Peer                 // related peer
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}
```

接下来是encryption过程

```go
/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var paddingZeros [PaddingMultiple]byte
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		for _, elem := range elemsContainer.elems {
			// populate header fields
			header := elem.buffer[:MessageTransportHeaderSize]

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, MessageTransportType)
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			// pad content to multiple of 16
			paddingSize := calculatePaddingSize(len(elem.packet), int(device.tun.mtu.Load()))
			elem.packet = append(elem.packet, paddingZeros[:paddingSize]...)

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				header,
				nonce[:],
				elem.packet,
				nil,
			)
		}
		elemsContainer.Unlock()
	}
}

```

此处加密已经结束了，等待发送，但是目前除了elemsContainer的锁被解开，elem.packet被加密以外，没有把elem发到其他地方，所以可读性比较差，此处回想`peer.queue.outbound.c <- elemsContainer`，寻找peer的outbound在哪里，我们可以找到如下部分。

```go
// device/peer.go line 172
func (peer *Peer) Start() {
	// should never start a peer on a closed device
	if peer.device.isClosed() {
		return
	}

	// prevent simultaneous start/stop operations
	peer.state.Lock()
	defer peer.state.Unlock()

	if peer.isRunning.Load() {
		return
	}

	device := peer.device
	device.log.Verbosef("%v - Starting", peer)

	// reset routine state
	peer.stopping.Wait()
	peer.stopping.Add(2)

	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now().Add(-(RekeyTimeout + time.Second))
	peer.handshake.mutex.Unlock()

	peer.device.queue.encryption.wg.Add(1) // keep encryption queue open for our writes

	peer.timersStart()

	device.flushInboundQueue(peer.queue.inbound)
	device.flushOutboundQueue(peer.queue.outbound)

	// Use the device batch size, not the bind batch size, as the device size is
	// the size of the batch pools.
	batchSize := peer.device.BatchSize()
	go peer.RoutineSequentialSender(batchSize) // 这就是我们要找的peer发送器
	go peer.RoutineSequentialReceiver(batchSize)

	peer.isRunning.Store(true)
}
```

这个部分会在device启动的时候被调用

```go
// device/device.go line 169
// upLocked attempts to bring the device up and reports whether it succeeded.
// The caller must hold device.state.mu and is responsible for updating device.state.state.
func (device *Device) upLocked() error {
	if err := device.BindUpdate(); err != nil {
		device.log.Errorf("Unable to update bind: %v", err)
		return err
	}

	// The IPC set operation waits for peers to be created before calling Start() on them,
	// so if there's a concurrent IPC set request happening, we should wait for it to complete.
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Start() // here!!!
		if peer.persistentKeepaliveInterval.Load() > 0 {
			peer.SendKeepalive()
		}
	}
	device.peers.RUnlock()
	return nil
}
```

此处又逆天的返回到device/send.go，说实话我已经无语啦

```go
func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential sender - started", peer)

 	// 发送端也要使用类似tun接口
	// 三个参数，对应bufs，sizes，batchsize
	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.outbound.c {
		bufs = bufs[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// 这勾八是啥啊？
			// peer has been stopped; return re-usable elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		elemsContainer.Lock() // 此处获取锁，没锁不发，保证是加密后的packet
		for _, elem := range elemsContainer.elems {
			if len(elem.packet) != MessageKeepaliveSize {
				dataSent = true
			}
			bufs = append(bufs, elem.packet)
		}

		peer.timersAnyAuthenticatedPacketTraversal()
		peer.timersAnyAuthenticatedPacketSent()

		err := peer.SendBuffers(bufs) // 说一千道一万终于发送了
		if dataSent {
			peer.timersDataSent()
		}
		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			var errGSO conn.ErrUDPGSODisabled
			if errors.As(err, &errGSO) {
				device.log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}

```

```go
func (peer *Peer) SendBuffers(buffers [][]byte) error {
	peer.device.net.RLock()
	defer peer.device.net.RUnlock()

	if peer.device.isClosed() {
		return nil
	}

	peer.endpoint.Lock()
	endpoint := peer.endpoint.val
	if endpoint == nil {
		peer.endpoint.Unlock()
		return errors.New("no known endpoint for peer")
	}
	if peer.endpoint.clearSrcOnTx {
		endpoint.ClearSrc()
		peer.endpoint.clearSrcOnTx = false
	}
	peer.endpoint.Unlock()

	// 此处找到了端点，调用bind接口，发送到对端地址
	err := peer.device.net.bind.Send(buffers, endpoint) 
	if err == nil {
		var totalLen uint64
		for _, b := range buffers {
			totalLen += uint64(len(b))
		}
		peer.txBytes.Add(totalLen)
	}
	return err
}
```

至此为止，整个发送流程就结束了，回顾一下整个流程以及解耦方式，可以看到wireguard为了性能牺牲了多少，也可以看出来它其实可读性不是很高，代码冗余度也不低...

### Inbound

说实话我想直接进入Handshake部分，但是由于结构体定义可知，其实handshake属于inbound，所以只能先从inbound来了。

```go
// device/receive.go line 24
type QueueHandshakeElement struct {
	msgType  uint32
	packet   []byte
	endpoint conn.Endpoint
	buffer   *[MaxMessageSize]byte
}

type QueueInboundElement struct {
	buffer   *[MaxMessageSize]byte
	packet   []byte
	counter  uint64
	keypair  *Keypair
	endpoint conn.Endpoint
}

// device/send.go line 47
type QueueOutboundElement struct {
	buffer  *[MaxMessageSize]byte // slice holding the packet data
	packet  []byte                // slice of "buffer" (always!)
	nonce   uint64                // nonce for encryption
	keypair *Keypair              // keypair for encryption
	peer    *Peer                 // related peer
}
```

```go
// device/receive.go line 67
/* Receives incoming datagrams for the device
 *
 * Every time the bind is updated a new routine is started for
 * IPv4 and IPv6 (separately)
 */
func (device *Device) RoutineReceiveIncoming(maxBatchSize int, recv conn.ReceiveFunc) {
	recvName := recv.PrettyName()
	defer func() {
		device.log.Verbosef("Routine: receive incoming %s - stopped", recvName)
		device.queue.decryption.wg.Done()
		device.queue.handshake.wg.Done()
		device.net.stopping.Done()
	}()

	device.log.Verbosef("Routine: receive incoming %s - started", recvName)

	// receive datagrams until conn is closed
	// 经过outbound，基本上这些都是啥能看出来了
	var (
		bufsArrs    = make([]*[MaxMessageSize]byte, maxBatchSize)
		bufs        = make([][]byte, maxBatchSize)
		err         error
		sizes       = make([]int, maxBatchSize)
		count       int
		endpoints   = make([]conn.Endpoint, maxBatchSize)
		deathSpiral int
		elemsByPeer = make(map[*Peer]*QueueInboundElementsContainer, maxBatchSize)
	)

	for i := range bufsArrs {
		bufsArrs[i] = device.GetMessageBuffer()
		bufs[i] = bufsArrs[i][:]
	}

	defer func() {
		for i := 0; i < maxBatchSize; i++ {
			if bufsArrs[i] != nil {
				device.PutMessageBuffer(bufsArrs[i])
			}
		}
	}()

	for {
		count, err = recv(bufs, sizes, endpoints)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			device.log.Verbosef("Failed to receive %s packet: %v", recvName, err)
			if neterr, ok := err.(net.Error); ok && !neterr.Temporary() {
				return
			}
			if deathSpiral < 10 {
				deathSpiral++
				time.Sleep(time.Second / 3)
				continue
			}
			return
		}
		deathSpiral = 0

		// handle each packet in the batch
		for i, size := range sizes[:count] {
			if size < MinMessageSize {
				continue
			}

			// check size of packet
			packet := bufsArrs[i][:size]
			// 前四位获取消息类型
			msgType := binary.LittleEndian.Uint32(packet[:4])

			switch msgType {
			// const (
			// 	MessageInitiationType  = 1
			// 	MessageResponseType    = 2
			// 	MessageCookieReplyType = 3
			// 	MessageTransportType   = 4
			// )
			// check if transport
			case MessageTransportType: // 4
				// check size
				if len(packet) < MessageTransportSize {
					continue
				}

				// lookup key pair
				receiver := binary.LittleEndian.Uint32(
					// packet[4:8]
					packet[MessageTransportOffsetReceiver:MessageTransportOffsetCounter],
				)
				// 此处使用的是indexTable，而非allowedips
				// 功能相似，但是receiver不是bytes类型，而是uint32
				value := device.indexTable.Lookup(receiver)
				keypair := value.keypair
				if keypair == nil {
					continue
				}

				// check keypair expiry
				// 这个说实话没看懂
				if keypair.created.Add(RejectAfterTime).Before(time.Now()) {
					continue
				}

				// create work element
				// 这里的操作大同小异了，从对象池拿东西，然后放进peer队列，再清空
				peer := value.peer
				elem := device.GetInboundElement()
				elem.packet = packet
				elem.buffer = bufsArrs[i]
				elem.keypair = keypair
				elem.endpoint = endpoints[i]
				elem.counter = 0

				elemsForPeer, ok := elemsByPeer[peer]
				if !ok {
					elemsForPeer = device.GetInboundElementsContainer()
					elemsForPeer.Lock()
					elemsByPeer[peer] = elemsForPeer
				}
				elemsForPeer.elems = append(elemsForPeer.elems, elem)
				bufsArrs[i] = device.GetMessageBuffer()
				bufs[i] = bufsArrs[i][:]
				continue

			// otherwise it is a fixed size & handshake related packet
			case MessageInitiationType:
				if len(packet) != MessageInitiationSize {
					continue
				}

			case MessageResponseType:
				if len(packet) != MessageResponseSize {
					continue
				}

			case MessageCookieReplyType:
				if len(packet) != MessageCookieReplySize {
					continue
				}

			default:
				device.log.Verbosef("Received message with unknown type")
				continue
			}

			// 将解析出的握手类报文，非阻塞地投递到 handshake 处理队列
			// 使用 select 的 default 分支
			// 表示如果队列已满，不等待，直接放弃本次投递（避免阻塞数据面/接收循环）
			select {
			case device.queue.handshake.c <- QueueHandshakeElement{
				msgType:  msgType,
				buffer:   bufsArrs[i],
				packet:   packet,
				endpoint: endpoints[i],
			}:
				bufsArrs[i] = device.GetMessageBuffer()
				bufs[i] = bufsArrs[i][:]
			default:
			}
		}
		for peer, elemsContainer := range elemsByPeer {
			if peer.isRunning.Load() {
				peer.queue.inbound.c <- elemsContainer
				device.queue.decryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					device.PutMessageBuffer(elem.buffer)
					device.PutInboundElement(elem)
				}
				device.PutInboundElementsContainer(elemsContainer)
			}
			delete(elemsByPeer, peer)
		}
	}
}

func (device *Device) RoutineDecryption(id int) {
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: decryption worker %d - stopped", id)
	device.log.Verbosef("Routine: decryption worker %d - started", id)

	for elemsContainer := range device.queue.decryption.c {
		for _, elem := range elemsContainer.elems {
			// split message into fields
			// counter := elem.packet[8:16]
			counter := elem.packet[MessageTransportOffsetCounter:MessageTransportOffsetContent]
			// content := elem.packet[16:]
			content := elem.packet[MessageTransportOffsetContent:]

			// decrypt and release to consumer
			var err error
			elem.counter = binary.LittleEndian.Uint64(counter)
			// copy counter to nonce
			binary.LittleEndian.PutUint64(nonce[0x4:0xc], elem.counter)
			elem.packet, err = elem.keypair.receive.Open(
				content[:0],
				nonce[:],
				content,
				nil,
			)
			if err != nil {
				elem.packet = nil
			}
		}
		elemsContainer.Unlock()
	}
}
```

至此，所有数据包解密完成，现在看看接收装置：

```go
func (peer *Peer) RoutineSequentialReceiver(maxBatchSize int) {
	device := peer.device
	defer func() {
		device.log.Verbosef("%v - Routine: sequential receiver - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential receiver - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.inbound.c {
		if elemsContainer == nil {
			return
		}
		elemsContainer.Lock()
		validTailPacket := -1
		dataPacketReceived := false
		rxBytesLen := uint64(0)
		for i, elem := range elemsContainer.elems {
			if elem.packet == nil {
				// decryption failed
				continue
			}

			validTailPacket = i
			if peer.ReceivedWithKeypair(elem.keypair) {
				peer.SetEndpointFromPacket(elem.endpoint)
				peer.timersHandshakeComplete()
				peer.SendStagedPackets()
			}
			rxBytesLen += uint64(len(elem.packet) + MinMessageSize)

			if len(elem.packet) == 0 {
				device.log.Verbosef("%v - Receiving keepalive packet", peer)
				continue
			}
			dataPacketReceived = true

			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				field := elem.packet[IPv4offsetTotalLength : IPv4offsetTotalLength+2]
				length := binary.BigEndian.Uint16(field)
				if int(length) > len(elem.packet) || int(length) < ipv4.HeaderLen {
					continue
				}
				elem.packet = elem.packet[:length]
				src := elem.packet[IPv4offsetSrc : IPv4offsetSrc+net.IPv4len]
				if device.allowedips.Lookup(src) != peer {
					device.log.Verbosef("IPv4 packet with disallowed source address from %v", peer)
					continue
				}

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				field := elem.packet[IPv6offsetPayloadLength : IPv6offsetPayloadLength+2]
				length := binary.BigEndian.Uint16(field)
				length += ipv6.HeaderLen
				if int(length) > len(elem.packet) {
					continue
				}
				elem.packet = elem.packet[:length]
				src := elem.packet[IPv6offsetSrc : IPv6offsetSrc+net.IPv6len]
				if device.allowedips.Lookup(src) != peer {
					device.log.Verbosef("IPv6 packet with disallowed source address from %v", peer)
					continue
				}

			default:
				device.log.Verbosef("Packet with invalid IP version from %v", peer)
				continue
			}

			bufs = append(bufs, elem.buffer[:MessageTransportOffsetContent+len(elem.packet)])
		}

		peer.rxBytes.Add(rxBytesLen)
		if validTailPacket >= 0 {
			peer.SetEndpointFromPacket(elemsContainer.elems[validTailPacket].endpoint)
			peer.keepKeyFreshReceiving()
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()
		}
		if dataPacketReceived {
			peer.timersDataReceived()
		}
		if len(bufs) > 0 {
			// content := elem.packet[MessageTransportOffsetContent:]
			_, err := device.tun.device.Write(bufs, MessageTransportOffsetContent)
			if err != nil && !device.isClosed() {
				device.log.Errorf("Failed to write packets to TUN device: %v", err)
			}
		}
		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutInboundElement(elem)
		}
		bufs = bufs[:0]
		device.PutInboundElementsContainer(elemsContainer)
	}
}
```

### Handshake

接下来解析两部分inbound的第二种，就是握手类型。

```go
// device/noise-protocol.go line 85
type MessageInitiation struct {
	Type      uint32
	Sender    uint32
	Ephemeral NoisePublicKey
	Static    [NoisePublicKeySize + poly1305.TagSize]byte
	Timestamp [tai64n.TimestampSize + poly1305.TagSize]byte
	MAC1      [blake2s.Size128]byte
	MAC2      [blake2s.Size128]byte
}

type MessageResponse struct {
	Type      uint32
	Sender    uint32
	Receiver  uint32
	Ephemeral NoisePublicKey
	Empty     [poly1305.TagSize]byte
	MAC1      [blake2s.Size128]byte
	MAC2      [blake2s.Size128]byte
}

type MessageTransport struct {
	Type     uint32
	Receiver uint32
	Counter  uint64
	Content  []byte
}

type MessageCookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    [chacha20poly1305.NonceSizeX]byte
	Cookie   [blake2s.Size128 + poly1305.TagSize]byte
}

// device/receive.go line 270
/* Handles incoming packets related to handshake */
func (device *Device) RoutineHandshake(id int) {
	defer func() {
		device.log.Verbosef("Routine: handshake worker %d - stopped", id)
		device.queue.encryption.wg.Done()
	}()
	device.log.Verbosef("Routine: handshake worker %d - started", id)

	for elem := range device.queue.handshake.c {
		// handle cookie fields and ratelimiting
		switch elem.msgType {
		case MessageInitiationType, MessageResponseType:
			// check mac fields and maybe ratelimit
			if !device.cookieChecker.CheckMAC1(elem.packet) {
				device.log.Verbosef("Received packet with invalid mac1")
				goto skip
			}

			// endpoints destination address is the source of the datagram
			if device.IsUnderLoad() {
				// verify MAC2 field
				if !device.cookieChecker.CheckMAC2(elem.packet, elem.endpoint.DstToBytes()) {
					device.SendHandshakeCookie(&elem)

					// func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
					// 	device.log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

					// 	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
					// 	reply, err := device.cookieChecker.CreateReply(initiatingElem.packet, sender, initiatingElem.endpoint.DstToBytes())
					// 	if err != nil {
					// 		device.log.Errorf("Failed to create cookie reply: %v", err)
					// 		return err
					// 	}

					// 	packet := make([]byte, MessageCookieReplySize)
					// 	_ = reply.marshal(packet)
					// 	// TODO: allocation could be avoided
					// 	device.net.bind.Send([][]byte{packet}, initiatingElem.endpoint)

					// 	return nil
					// }

					goto skip
				}

				// check ratelimiter
				if !device.rate.limiter.Allow(elem.endpoint.DstIP()) {
					goto skip
				}
			}

		case MessageCookieReplyType:
			// unmarshal packet
			var reply MessageCookieReply
			err := reply.unmarshal(elem.packet)
			if err != nil {
				device.log.Verbosef("Failed to decode cookie reply")
				goto skip
			}

			// lookup peer from index
			entry := device.indexTable.Lookup(reply.Receiver)
			if entry.peer == nil {
				goto skip
			}

			// consume reply
			if peer := entry.peer; peer.isRunning.Load() {
				device.log.Verbosef("Receiving cookie response from %s", elem.endpoint.DstToString())
				if !peer.cookieGenerator.ConsumeReply(&reply) {
					device.log.Verbosef("Could not decrypt invalid cookie response")
				}
			}

			goto skip

		default:
			device.log.Errorf("Invalid packet ended up in the handshake queue")
			goto skip
		}

		// handle handshake initiation/response content
		switch elem.msgType {
		/// 握手发起
		case MessageInitiationType:
			// unmarshal
			var msg MessageInitiation
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode initiation message")
				goto skip
			}

			// consume initiation
			// 解析msg对应的peerPK，从而获取合法的peer
			peer := device.ConsumeMessageInitiation(&msg)
			if peer == nil {
				device.log.Verbosef("Received invalid initiation message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update timers
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake initiation", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			// 发送握手返回
			peer.SendHandshakeResponse()

		// 握手响应
		case MessageResponseType:
			// unmarshal
			var msg MessageResponse
			err := msg.unmarshal(elem.packet)
			if err != nil {
				device.log.Errorf("Failed to decode response message")
				goto skip
			}

			// consume response
			peer := device.ConsumeMessageResponse(&msg)
			if peer == nil {
				device.log.Verbosef("Received invalid response message from %s", elem.endpoint.DstToString())
				goto skip
			}

			// update endpoint
			peer.SetEndpointFromPacket(elem.endpoint)

			device.log.Verbosef("%v - Received handshake response", peer)
			peer.rxBytes.Add(uint64(len(elem.packet)))

			// update timers
			peer.timersAnyAuthenticatedPacketTraversal()
			peer.timersAnyAuthenticatedPacketReceived()

			// derive keypair
			err = peer.BeginSymmetricSession()

			if err != nil {
				device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
				goto skip
			}

			peer.timersSessionDerived()
			peer.timersHandshakeComplete()
			peer.SendKeepalive()
		}
	skip:
		device.PutMessageBuffer(elem.buffer)
	}
}
```

到目前为止来看，没有找到主动发起握手的代码，秘密在于：

```go
func (peer *Peer) SendBuffers(buffers [][]byte) error {
	peer.device.net.RLock()
	defer peer.device.net.RUnlock()

	if peer.device.isClosed() {
		return nil
	}

	peer.endpoint.Lock()
	// 此处定义了endpoint.val值，如果没有可用值，是不会进行发送的
	// 从源头掐死了所有发送行为
	endpoint := peer.endpoint.val
	if endpoint == nil {
		peer.endpoint.Unlock()
		return errors.New("no known endpoint for peer")
	}
	if peer.endpoint.clearSrcOnTx {
		endpoint.ClearSrc()
		peer.endpoint.clearSrcOnTx = false
	}
	peer.endpoint.Unlock()

	err := peer.device.net.bind.Send(buffers, endpoint)
	if err == nil {
		var totalLen uint64
		for _, b := range buffers {
			totalLen += uint64(len(b))
		}
		peer.txBytes.Add(totalLen)
	}
	return err
}
```
