# A fictional runtime whose claims rest on source review only, which is never
# enough evidence. The platform label is synthetic. Describes no real product.
openpar-profile 3
runtime example-runtime
revision r1
configuration static
platform synthetic-single
limit processors 60
limit segments 1
needs vmx
needs ept
needs vt-d
needs interrupt-remapping
support exclusive-cpu conditional dedicated-processors
observed exclusive-cpu source-reviewed passed origin declared applies unknown freshness unknown
support private-memory conditional disjoint-ranges setup-verified tested-configuration
observed private-memory source-reviewed passed origin declared applies unknown freshness unknown
support dma-remapping unknown
observed dma-remapping source-reviewed inconclusive origin declared applies unknown freshness unknown
support interrupt-remapping unknown
observed interrupt-remapping source-reviewed inconclusive origin declared applies unknown freshness unknown
support independent-launch unsupported
observed independent-launch source-reviewed failed origin declared applies unknown freshness unknown
support independent-shutdown conditional peer-running
observed independent-shutdown source-reviewed passed origin declared applies unknown freshness unknown
support operator-relaunch unsupported
observed operator-relaunch source-reviewed failed origin declared applies unknown freshness unknown
support guest-reboot unsupported
observed guest-reboot source-reviewed failed origin declared applies unknown freshness unknown
support fault-containment conditional peer-running
observed fault-containment source-reviewed passed origin declared applies unknown freshness unknown
support device-reset-containment unsupported
observed device-reset-containment source-reviewed failed origin declared applies unknown freshness unknown
support host-independence conditional no-management-guest
observed host-independence source-reviewed passed origin declared applies unknown freshness unknown
