/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import { InstanceOrigins } from "../../src/static/taint/instanceOrigins";

describe("instance origins", () => {
    it("distinguishes an object's identity from its current origin", () => {
        const origins = new InstanceOrigins();
        const original = {};
        const first = {};
        const second = {};
        const initial = origins.identity(first);
        origins.set(first, origins.get(original));
        origins.set(second, origins.identity(first));
        expect(origins.identity(first)).toBe(initial);
        expect(origins.get(first)).toBe(origins.get(original));
        expect(origins.get(second)).toBe(initial);
        expect(origins.get(second)).not.toBe(origins.get(first));
    });

    it("keeps independent tracker associations on shared objects", () => {
        const first = new InstanceOrigins();
        const second = new InstanceOrigins();
        const shared = {};
        const original = {};
        const other = {};
        first.set(shared, first.get(original));
        expect(second.get(shared)).toBe(second.identity(shared));
        second.set(shared, second.get(other));
        expect(first.get(shared)).toBe(first.get(original));
        expect(second.get(shared)).toBe(second.get(other));
        first.set(shared, first.identity(shared));
        expect(second.get(shared)).toBe(second.get(other));
    });

    it("does not transfer identity or provenance through object spread", () => {
        const origins = new InstanceOrigins();
        const original = { value: 1 };
        origins.set(original, origins.get({}));
        const clone = { ...original };
        expect(clone).toEqual({ value: 1 });
        expect(origins.identity(clone)).not.toBe(origins.identity(original));
        expect(origins.get(clone)).not.toBe(origins.get(original));
    });

    it("gives a fresh object its own identity, including through a prototype", () => {
        const origins = new InstanceOrigins();
        const original = {};
        const clone = {};
        origins.initialize(clone, origins.get(original));
        expect(origins.get(clone)).toBe(origins.get(original));
        expect(origins.identity(clone)).not.toBe(origins.identity(original));
        const inherited = Object.create(clone) as object;
        expect(origins.get(inherited)).not.toBe(origins.get(clone));
        expect(origins.identity(inherited)).not.toBe(origins.identity(clone));
    });

    it("supports non-extensible objects without changing their fields", () => {
        const first = new InstanceOrigins();
        const second = new InstanceOrigins();
        const frozen = Object.freeze({ value: 1 });
        const key = first.identity(frozen);
        expect(second.identity(frozen)).toBe(key);
        first.set(frozen, first.get({}));
        second.set(frozen, second.get({}));
        expect(first.get(frozen)).not.toBe(second.get(frozen));
        expect(first.identity(frozen)).toBe(key);
        expect(Reflect.ownKeys(frozen)).toEqual(["value"]);
    });
});
