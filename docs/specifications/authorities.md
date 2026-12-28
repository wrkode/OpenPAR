# Authorities

Who may ask a partition monitor to do what, how orders are numbered, and what is still accepted when the monitor's clock cannot be trusted.

**Status: model only.** The semantics are modeled in `authorization.rs`, `progress.rs` and `progress_reference.rs` of [`crates/native-model`](../../crates/native-model). There is no management endpoint, no encoding of an order, no signature scheme and no key handling. The models take authorizations to be [unforgeable](partition-models.md#3-assumptions); nothing establishes that.

## 1. Separate authorities

Each authority is held separately. None implies another.

| Authority | Permits | Does not permit |
|---|---|---|
| Partition operation | start, stop, restart or recover one named partition | anything on another partition, containment, platform recovery |
| Instance containment | stop one named instance of a partition | stopping a later instance; starting or recovering anything |
| Partition containment | stop whichever instance occupies one partition | the same |
| Platform containment | stop every partition | the same; it does not withdraw the platform guarantees |
| Platform recovery | restore the platform guarantees after an escalation | starting, restarting or recovering a partition |
| Revocation | refuse a partition's operation numbers up to a given one | anything else |

A guest may reboot or shut down itself and nothing else. No partition has authority by its position or name. A partition that relays requests adds no authority of its own.

The monitor contains failures by its own rules, without an order. It never recovers a partition or the platform on its own.

The model distinguishes the kinds of order; it does not model who holds which authority or how that would be checked.

## 2. Operations and orders

An **authorization** permits one partition operation. It is defined by [rule 3 of partition operations](partition-operations.md#2-rules) and names the partition's state version, so any change of the partition makes it stale.

An **order** contains, recovers the platform or revokes. It carries no state version, because containment only takes service away. It is bound to the plan, the boot, the sequencer, a number and a last valid tick.

## 3. Containment scopes

| Scope | Names | If the instance has changed |
|---|---|---|
| Instance | a partition and an execution epoch | refused as `wrong-instance` |
| Partition | a partition | stops the present instance |
| Platform | nothing | stops every partition |

**Instance containment is the default.** A delayed order cannot stop an instance its issuer did not mean.

The execution epoch counts *confirmed* launches. Between the command to launch and its confirmation, the partition still has the previous epoch, so an order for the previous instance is accepted and ends the launch in progress.

Containment leaves each partition it stops in the failed phase, including one that was already stopped, unless it is quarantined. Each then needs its own authorized recovery. In the model containment takes effect at once and marks no resource uncertain. A real monitor would have to confirm that every processor stopped; that is not modeled.

## 4. Binding to plan and boot

Every authorization and order names the plan identity and the boot identity. Any other value is refused as `wrong-binding`. A new boot thus invalidates everything issued before it.

## 5. The single sequencing authority

**One logical authority issues the numbers of every authorization and order.** Its identity is configured at bootstrap; the bootstrap manifest has a `sequencer` line for it. Every authorization and order carries the identity, and another one is refused as `wrong-sequencer`. Several clients may ask for authorizations, but only the sequencer numbers them, so two clients cannot produce conflicting sequences.

Numbers are 64 bits and must increase within a scope:

| Scope | Covers |
|---|---|
| Operations of one partition | its authorizations, and revocation |
| Containment of one partition | instance and partition containment together |
| Platform containment | platform containment orders |
| Platform recovery | platform recovery orders |

A number at or below the last one accepted in its scope is refused as `replayed`. Presenting the last accepted authorization again, unchanged, is answered `repeated` and does nothing. An order presented again is refused.

**A sequencer that loses its counter must stop issuing until a new boot.** It cannot resume from the monitor's highest accepted number: orders with higher numbers may already be issued and still on their way, and the sequencer would issue those numbers a second time. This rule lies outside the monitor and is not modeled.

The model fixes the configured sequencer to identity 1. The sequencer itself does not exist.

## 6. Freshness and the logical clock

Expiry is judged only by the monitor's logical clock, never by wall-clock time from a client or firmware. Freshness is lost when the clock is found stalled, moved back or discontinuous, or when it reaches its last usable value. It returns only with a new boot. Detection is an input to the model, `ClockFault`; how a monitor would detect it is not specified.

When freshness is lost, every operation in progress ends as if its step had not been confirmed. Running guests are not touched. From then on:

| Input | Without freshness |
|---|---|
| Partition operations, guest reboot and shutdown | refused, `no-freshness` |
| Platform recovery | refused |
| The monitor's own containment | acts |
| Instance containment | accepted |
| Revocation | accepted |
| Partition and platform containment | section 7 |

The expiry of an order that is still accepted cannot be judged and is not checked. Its binding, sequencer and number are.

## 7. The emergency authorization policy

An **emergency authorization policy** is a configuration, fixed for a boot, that states whether broad containment orders are accepted without freshness. It is **off by default**. In the model it is one flag, set by `with_emergency_policy`. Who may issue such orders and how they are otherwise limited would belong to the policy, and is neither modeled nor specified.

**C7. Without freshness, containment of one instance is still accepted. Partition-wide and platform-wide containment orders are refused as `no-freshness`, unless an emergency authorization policy is configured.**

The reason is what a stale order can do. An instance order names its epoch and cannot stop a later instance. A broad order has no such limit: delayed, it can stop partitions that nobody now means to stop.

The policy covers broad containment only. Partition operations and platform recovery stay refused. The monitor's own containment needs neither an order nor freshness.

**Consequence.** With a failed clock and no policy, an operator can stop instances one by one but cannot stop a partition regardless of its instance, or all partitions at once, by order. The remaining choice is to reset the machine.

C7 is invariant S20 of the [partition models](partition-models.md#8-asynchronous-progress-s1-to-s20-v1-to-v6).

## 8. Acknowledged revocation

A revocation raises a partition's operation floor to its own number. Authorizations at or below the floor are then refused.

| State | Established by |
|---|---|
| Requested | the issuer's own record |
| Delivered | the monitor received it |
| Acknowledged and effective | the monitor accepted it and reported the new floor |

**Issuing a revocation, or a newer authorization, does not make an earlier authorization ineffective.** Until the monitor accepts the newer one, the older one can still be used. An issuer that needs certainty needs the acknowledgement.

Revocation does not end an operation already accepted.

## 9. Platform recovery

An escalation withdraws the platform guarantees, stops every partition, increases the platform failure epoch and discards the last observation of the platform. A platform recovery order names the failure epoch and the identity of an observation made after that failure. It is accepted only if:

- the guarantees are withdrawn, and freshness holds;
- it names the current failure epoch;
- it names the current observation, and that observation found the guarantees to hold;
- no guest runs and no operation is in progress.

A second escalation invalidates outstanding orders and earlier observations. The failure epoch is 32 bits; when it is used up, recovery is refused until a new boot.

Recovery restores the guarantees and nothing else. Every partition still needs its own recovery. How the platform would be observed is not specified; the model takes the result as an input.

## 10. Loss of the management endpoint

When the endpoint is down, every request and order is refused, including containment. Operations in progress continue, running guests are not touched, and the monitor still contains failures by its own rules.
