/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"sync"
)

type WaitPool struct {
	pool  sync.Pool
	cond  sync.Cond
	lock  sync.Mutex
	count uint32 // Get calls not yet Put back
	max   uint32
}

func NewWaitPool(max uint32, new func() any) *WaitPool {
	p := &WaitPool{pool: sync.Pool{New: new}, max: max}
	p.cond = sync.Cond{L: &p.lock}
	return p
}

func (p *WaitPool) hasAccounting() bool {
	return p != nil && p.max != 0
}

func (p *WaitPool) Get() any {
	if p.max != 0 {
		p.lock.Lock()
		for p.count >= p.max {
			p.cond.Wait()
		}
		p.count++
		p.lock.Unlock()
	}
	return p.pool.Get()
}

func (p *WaitPool) Put(x any) {
	p.pool.Put(x)
	if p.max == 0 {
		return
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	p.count--
	p.cond.Signal()
}

// DevicePools holds the buffer pools used by a Device. A single DevicePools
// may be shared across multiple Devices to reduce memory overhead from
// per-device sync.Pool retention.
type DevicePools struct {
	messageBuffers            *WaitPool
	inboundElements           *WaitPool
	outboundElements          *WaitPool
	inboundElementsContainer  *WaitPool
	outboundElementsContainer *WaitPool
}

// NewDevicePools creates a set of buffer pools suitable for sharing across
// multiple Devices. The batchSize parameter sets the initial slice capacity
// for element containers; use the maximum BatchSize across all Devices that
// will share these pools.
func NewDevicePools(batchSize int) *DevicePools {
	return &DevicePools{
		messageBuffers: NewWaitPool(PreallocatedBuffersPerPool, func() any {
			return new([MaxMessageSize]byte)
		}),
		inboundElements: NewWaitPool(PreallocatedBuffersPerPool, func() any {
			return new(QueueInboundElement)
		}),
		outboundElements: NewWaitPool(PreallocatedBuffersPerPool, func() any {
			return new(QueueOutboundElement)
		}),
		inboundElementsContainer: NewWaitPool(PreallocatedBuffersPerPool, func() any {
			s := make([]*QueueInboundElement, 0, batchSize)
			return &QueueInboundElementsContainer{elems: s}
		}),
		outboundElementsContainer: NewWaitPool(PreallocatedBuffersPerPool, func() any {
			s := make([]*QueueOutboundElement, 0, batchSize)
			return &QueueOutboundElementsContainer{elems: s}
		}),
	}
}

func (device *Device) PopulatePools() {
	if device.pool != nil {
		return
	}
	device.pool = NewDevicePools(device.BatchSize())
}

func (device *Device) GetInboundElementsContainer() *QueueInboundElementsContainer {
	c := device.pool.inboundElementsContainer.Get().(*QueueInboundElementsContainer)
	return c
}

func (device *Device) PutInboundElementsContainer(c *QueueInboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.inboundElementsContainer.Put(c)
}

func (device *Device) GetOutboundElementsContainer() *QueueOutboundElementsContainer {
	c := device.pool.outboundElementsContainer.Get().(*QueueOutboundElementsContainer)
	return c
}

func (device *Device) PutOutboundElementsContainer(c *QueueOutboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.outboundElementsContainer.Put(c)
}

func (device *Device) GetMessageBuffer() *[MaxMessageSize]byte {
	return device.pool.messageBuffers.Get().(*[MaxMessageSize]byte)
}

func (device *Device) PutMessageBuffer(msg *[MaxMessageSize]byte) {
	device.pool.messageBuffers.Put(msg)
}

func (device *Device) GetInboundElement() *QueueInboundElement {
	return device.pool.inboundElements.Get().(*QueueInboundElement)
}

func (device *Device) PutInboundElement(elem *QueueInboundElement) {
	elem.clearPointers()
	device.pool.inboundElements.Put(elem)
}

func (device *Device) GetOutboundElement() *QueueOutboundElement {
	return device.pool.outboundElements.Get().(*QueueOutboundElement)
}

func (device *Device) PutOutboundElement(elem *QueueOutboundElement) {
	elem.clearPointers()
	device.pool.outboundElements.Put(elem)
}
