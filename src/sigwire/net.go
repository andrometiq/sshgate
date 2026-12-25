package sigwire

// Fixed strings of the per-read network permission. The gate, the signer and
// the MCP compare these exact bytes, so they live here, in the one package all
// three link; TestNetWireConstants pins each value.
const (
	// EnvelopePrefix marks an attempted read envelope: a gate line starting
	// with these bytes is parsed as an envelope, and the MCP refuses an agent
	// command that starts with them.
	EnvelopePrefix = "SSHGATE_READ"
	// EnvelopeVerb is the version-1 read-envelope verb.
	EnvelopeVerb = "SSHGATE_READ1"
	// EnvelopeFlagConfined and EnvelopeFlagNet are the envelope's flags.
	EnvelopeFlagConfined = "confined"
	EnvelopeFlagNet      = "net"
	// EnvelopeConfinedNet is the one envelope the MCP sends: this prefix
	// followed directly by the command (note the trailing space).
	EnvelopeConfinedNet = "SSHGATE_READ1 confined,net "
)

// Gate deny lines. The gate prints each as "gate: " + constant; the MCP maps
// them to its own error identities.
const (
	GateDenyBadEnvelope     = "bad envelope"
	GateDenyNetNotPermitted = "network not permitted on this host"
	GateDenyNetReadsOnly    = "network grant covers reads only"
	GateDenyNetDaemonRead   = "network is not available for daemon-read verbs"
	GateDenyEnvelopeNotRead = "the read envelope carries reads only"
	GateDenySignedEnvelope  = "the read envelope is unsigned-only"
	// GateNetUnsupported is the text of a gate's refusal of a signed payload
	// with Net set, for gate builds that do not yet honour signed network
	// grants.
	GateNetUnsupported = "signed network grants are not supported by this gate build"
	// GateDenyReplay is printed by the gate on exit 65 when a signed message
	// has already been admitted by the nonce ledger.
	GateDenyReplay = "signature already used"
	// GateDenyFloor is printed by the gate on exit 65 when a signed message
	// predates a boot, damage, or rebuild ledger floor.
	GateDenyFloor = "signature predates a ledger reset"
	// GateDenyUnknownKid is printed by the gate on exit 65 when a v2 envelope
	// names a signing key that its key set does not hold.
	GateDenyUnknownKid = "unknown signing key id"
	// GateDenyAccount is printed by the gate on exit 65 when a v2 envelope is
	// for another account than the one the gate runs as.
	GateDenyAccount = "signed payload account does not match this gate's account"
	// GateDenyOldEnvelope is printed by the gate on exit 65 when a v1 envelope
	// carries a command or a transfer leg. It holds the remedy, because the
	// client that gets it is older than this gate and has no text for it.
	GateDenyOldEnvelope = "this gate no longer accepts old-style signatures for commands and transfers: update SSHGate where the request came from, and its signer, then ask again"
)

// The gate's texts about read leases, all on exit 77. After a refusal, which
// starts with GateDenyLease, the read did not start and the lease is of no use.
// GateLeaseEnded comes from a read that did run, until its lease ended.
const (
	GateDenyLease        = "read lease refused: "
	GateDenyLeaseMissing = GateDenyLease + "this server runs a read only with a lease from the signer, and this command has none. Update SSHGate where it came from and restart it there; for plain ssh, see: sshgate lease"
	GateDenyLeaseFile    = GateDenyLease + "this server's lease.pub is damaged, its account can't read it, or others can write it. No unsigned read runs until the user repairs it"
	GateDenyLeaseInvalid = GateDenyLease + "the lease is damaged, good for more than 15 minutes, or of a form that this gate does not know"
	GateDenyLeaseKey     = GateDenyLease + "it is not signed with a lease key of this server: another signer, or the key was replaced"
	GateDenyLeaseUse     = GateDenyLease + "it was given to another program or for another command"
	GateDenyLeaseHost    = GateDenyLease + "it is for a server with another host key"
	GateDenyLeaseAccount = GateDenyLease + "it is for another account of this server"
	GateDenyLeaseCut     = GateDenyLease + "it was issued before the last revoke: run it again"
	gateDenyLeaseClock   = GateDenyLease + "it is good from %s to %s UTC, and this server's clock says %s UTC: the lease is old, or the clock of the signer or of this server is wrong"
	GateLeaseEnded       = "read stopped: its lease ended; run long jobs as an approved write into a file and read that"
)

// What the gate prints after the refusal of a change. It names no server and no
// complete command: a hostile server could print one too, and an agent would run it.
const (
	GateWriteHelp    = "a simpler read may run without approval. A person must approve a change: see sshgate sign --help, or use request_signature of the signer's MCP. Neither there? Ask the user. Don't reword or split the change"
	GateReadOnlyHelp = "this server runs no changes, and no signature helps. Tell the user"
)

// SignerNetUnsupported prefixes a signer's refusal of a sign request that
// asks for network.
const SignerNetUnsupported = "net_unsupported:"

// OldStrictDecodeNet appears in the refusal of a gate or signer built before
// the net field: both decode strictly and report it as an unknown field.
const OldStrictDecodeNet = `unknown field "net"`

// OldStrictDecodeV2 appears in the refusal of a pre-v0.4 gate or decoder that
// decodes strictly without the v2 envelope fields and rejects "v" as unknown.
const OldStrictDecodeV2 = `unknown field "v"`
