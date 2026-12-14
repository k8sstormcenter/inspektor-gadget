// Copyright 2023 The Inspektor Gadget authors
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

package gadgets

const (
	PinPath = "/sys/fs/bpf/gadget"

	PerfBufferPages = 64

	// Constant used to enable filtering by mount namespace inode id in eBPF.
	// Keep in syn with variable defined in include/gadget/mntns_filter.h.
	FilterByMntNsName = "gadget_filter_by_mntns"

	// Name of the map that stores the mount namespace inode id to filter on.
	// Keep in syn with name used in include/gadget/mntns_filter.h.
	MntNsFilterMapName = "gadget_mntns_filter_map"

	// Constant used to make the mount namespace filter also keep the mount
	// namespaces that were created, directly or not, from a selected one
	// (nested containers).
	// Keep in sync with variable defined in include/gadget/mntns_filter.h.
	FilterNestedName = "gadget_filter_nested"

	// Name of the map that stores, for a mount namespace, the mount namespace
	// it was created from. It is filled by pkg/nestedcontainers.
	// Keep in sync with name used in include/gadget/mntns_filter.h.
	NestedMntNsMapName = "gadget_nested_mntns_map"

	// Constant that holds the network namespace of the host. With nested
	// containers, a network gadget keeps a packet without socket record only
	// in another network namespace than this one.
	// Keep in sync with variable defined in include/gadget/filter.h.
	HostNetnsName = "gadget_host_netns"
)
