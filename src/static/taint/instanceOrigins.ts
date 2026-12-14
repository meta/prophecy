/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

interface Identity {
    id: number;
    owner: number;
    origin: number;
}

const identityKey = Symbol("instance identity");
const nonExtensibleIdentities = new WeakMap<object, Identity>();
let nextIdentity = 1;
let nextOwner = 1;

function identityFor(instance: object): Identity {
    const stored = (instance as { [identityKey]?: Identity })[identityKey];
    if (stored && Object.hasOwn(instance, identityKey)) return stored;
    if (!Object.isExtensible(instance)) {
        let identity = nonExtensibleIdentities.get(instance);
        if (!identity) {
            identity = { id: 0, owner: 0, origin: 0 };
            nonExtensibleIdentities.set(instance, identity);
        }
        return identity;
    }
    const identity = { id: 0, owner: 0, origin: 0 };
    // A spread/fork creates a new identity instead of copying this provenance.
    Object.defineProperty(instance, identityKey, { value: identity });
    return identity;
}

/** Identity-only provenance must not keep earlier mutable state graphs alive. */
export class InstanceOrigins {
    private readonly owner = nextOwner++;
    private foreignOrigins?: WeakMap<object, number>;

    identity(instance: object): number {
        const identity = identityFor(instance);
        return (identity.id ||= nextIdentity++);
    }

    get(instance: object): number {
        const identity = identityFor(instance);
        return identity.owner === this.owner
            ? identity.origin
            : (this.foreignOrigins?.get(instance) ?? (identity.id ||= nextIdentity++));
    }

    /** The destination is a new object, with no existing provenance. */
    initialize(instance: object, origin: number): void {
        Object.defineProperty(instance, identityKey, { value: { id: 0, owner: this.owner, origin } });
    }

    set(instance: object, origin: number): void {
        const identity = identityFor(instance);
        if (identity.owner === 0 || identity.owner === this.owner) {
            identity.owner = this.owner;
            identity.origin = origin;
        } else {
            // The same value can enter independent interprocedural trackers.
            (this.foreignOrigins ??= new WeakMap()).set(instance, origin);
        }
    }
}
