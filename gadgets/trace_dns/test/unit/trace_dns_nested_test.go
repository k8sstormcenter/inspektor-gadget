// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tests

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/gadgetrunner"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type nestedDNSEvent struct {
	Name string `json:"name"`
	Proc struct {
		Comm    string `json:"comm"`
		MntnsID uint64 `json:"mntns_id"`
	} `json:"proc"`
}

// dnsQuery returns a DNS query of type A for name.
func dnsQuery(name string) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// sendWithoutSocketRecord sends a DNS query from a raw socket. The socket
// enricher does not record raw sockets, so the packet has no socket record,
// like a packet forwarded from a nested container with a network namespace of
// its own.
func sendWithoutSocketRecord(payload []byte) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	udp := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40053)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	udp = append(udp, payload...)
	return syscall.Sendto(fd, udp, 0, &syscall.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}})
}

type hostNetnsKind int

const (
	hostNetnsOther hostNetnsKind = iota
	hostNetnsAttached
	hostNetnsUnknown
)

// TestTraceDnsNested checks the filter of a network gadget with nested
// containers. The gadget is attached to the network namespace of the test. The
// runner plays the selected container; it keeps that network namespace and
// has a mount namespace of its own.
func TestTraceDnsNested(t *testing.T) {
	gadgettesting.InitUnitTest(t)

	require.NoError(t, nestedcontainers.Start())
	t.Cleanup(nestedcontainers.Stop)

	var st syscall.Stat_t
	require.NoError(t, syscall.Stat("/proc/self/ns/net", &st))
	ownNetns := uint32(st.Ino)

	type attacher interface {
		AttachContainer(container *containercollection.Container) error
	}

	testCases := map[string]struct {
		// nested: the gadget gets the map of the tracker.
		nested bool
		// selectRunner: the mount namespace of the runner is selected.
		// Otherwise an unrelated one is.
		selectRunner bool
		// socketRecord: the query is sent by a child in a mount namespace
		// created from the runner's, from a socket in the same network
		// namespace. Otherwise the packet has no socket record.
		socketRecord bool
		// commFilter: the gadget is also filtered on a command name.
		commFilter bool
		// hostNetns: what the gadget gets as the network namespace of the
		// host: another one than the one it is attached to, the one it is
		// attached to, or none.
		hostNetns hostNetnsKind
		// wantFromChild: an event with the process of the child.
		wantFromChild bool
		// wantNoProcess: events without process (no socket record). Only
		// checked for a packet sent without socket record.
		wantNoProcess bool
	}{
		"same_netns_off": {selectRunner: true, socketRecord: true},
		"same_netns_on":  {nested: true, selectRunner: true, socketRecord: true, wantFromChild: true},
		// A packet with socket record is filtered the same way in the
		// network namespace of the host.
		"same_netns_on_host_netns": {nested: true, selectRunner: true, socketRecord: true, hostNetns: hostNetnsAttached, wantFromChild: true},
		// Another gadget selects the runner, this one does not: the socket
		// of the child is not below a selected mount namespace.
		"same_netns_other_tracer": {nested: true, socketRecord: true},
		"no_socket_record_off":    {selectRunner: true},
		"no_socket_record_on":     {nested: true, selectRunner: true, wantNoProcess: true},
		// The network namespace of the host forwards the packets of every
		// container of the node: there a packet without socket record is
		// not kept.
		"no_socket_record_on_host_netns": {nested: true, selectRunner: true, hostNetns: hostNetnsAttached},
		// Without the network namespace of the host, nothing tells that
		// the gadget is not attached to it.
		"no_socket_record_on_unknown_host_netns": {nested: true, selectRunner: true, hostNetns: hostNetnsUnknown},
		// A packet without socket record has no process to compare.
		"no_socket_record_on_comm": {nested: true, selectRunner: true, commFilter: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			domain := fmt.Sprintf("%s.nested-marker.example.com.", strings.ReplaceAll(name, "_", "-"))
			runner := utils.NewRunnerWithTest(t, &utils.RunnerConfig{HostNetwork: true})

			selected := runner.Info.MountNsID
			if !testCase.selectRunner {
				selected += 100
			}

			paramValues := api.ParamValues{
				"operator.oci.ebpf.ignore-failed": "false",
			}
			if testCase.commFilter {
				paramValues["operator.oci.ebpf.comm"] = "no-such-comm"
			}

			var child *utils.NestedChild
			opts := gadgetrunner.GadgetRunnerOpts[nestedDNSEvent]{
				Image:          "trace_dns",
				Timeout:        5 * time.Second,
				ParamValues:    paramValues,
				MntnsFilterMap: utils.CreateMntNsFilterMap(t, selected),
				OnGadgetRun: func(gadgetCtx operators.GadgetContext) error {
					instance, ok := gadgetCtx.GetVar("ebpfInstance")
					require.True(t, ok)
					require.NoError(t, instance.(attacher).AttachContainer(&containercollection.Container{
						Runtime: containercollection.RuntimeMetadata{
							BasicRuntimeMetadata: types.BasicRuntimeMetadata{ContainerPID: uint32(os.Getpid())},
						},
					}))

					if testCase.socketRecord {
						child = utils.StartNestedChild(t, runner,
							utils.NestedChildUDP("127.0.0.1:53", dnsQuery(domain)))
						return nil
					}
					return sendWithoutSocketRecord(dnsQuery(domain))
				},
			}
			if testCase.nested {
				opts.NestedMntnsMap = nestedcontainers.Map()
				switch testCase.hostNetns {
				case hostNetnsOther:
					opts.HostNetns = ownNetns + 1
				case hostNetnsAttached:
					opts.HostNetns = ownNetns
				}
			}
			gadgetRunner := gadgetrunner.NewGadgetRunner(t, opts)
			gadgetRunner.RunGadget()

			fromChild, noProcess := 0, 0
			for _, ev := range gadgetRunner.CapturedEvents {
				if ev.Name != domain {
					continue
				}
				switch {
				case ev.Proc.Comm == "":
					noProcess++
				case child != nil && ev.Proc.Comm == child.Comm && ev.Proc.MntnsID == child.MntnsID:
					fromChild++
				default:
					t.Errorf("unexpected event: %+v", ev)
				}
			}

			if testCase.wantFromChild {
				require.Equal(t, 1, fromChild, "one event with the process of the nested child")
				require.NotEqual(t, runner.Info.MountNsID, child.MntnsID)
			} else {
				require.Zero(t, fromChild, "no event with the process of the nested child")
			}
			// A query of the child goes through the loopback interface and
			// is seen a second time when it is received. That copy has the
			// socket record of whatever listens on port 53 of the host (a
			// local resolver), or none: nothing is expected of it.
			switch {
			case testCase.socketRecord:
			case testCase.wantNoProcess:
				require.NotZero(t, noProcess, "the packet without socket record must be traced")
			default:
				require.Zero(t, noProcess, "the packet without socket record must be dropped")
			}
		})
	}
}
