/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import * as ts from "typescript";

const cachedCheckers = new WeakMap<ts.TypeChecker, ts.TypeChecker>();

function memoizeQuery<Key extends object, Value>(query: (key: Key) => Value): (key: Key) => Value {
    const results = new WeakMap<Key, Value>();
    return (key) => {
        const cached = results.get(key);
        if (cached !== undefined || results.has(key)) return cached as Value;
        const result = query(key);
        results.set(key, result);
        return result;
    };
}

/** Semantic results belong to a checker, even when multiple programs share declaration ASTs. */
export function getCachedTypeChecker(checker: ts.TypeChecker): ts.TypeChecker {
    const existing = cachedCheckers.get(checker);
    if (existing) return existing;

    const resolvedSignature = memoizeQuery((node: ts.CallLikeExpression) => checker.getResolvedSignature(node));
    const cached: ts.TypeChecker = {
        ...checker,
        getSymbolAtLocation: memoizeQuery((node: ts.Node) => checker.getSymbolAtLocation(node)),
        getTypeAtLocation: memoizeQuery((node: ts.Node) => checker.getTypeAtLocation(node)),
        getContextualType: memoizeQuery((node: ts.Expression) => checker.getContextualType(node)),
        getFullyQualifiedName: memoizeQuery((symbol: ts.Symbol) => checker.getFullyQualifiedName(symbol)),
        getResolvedSignature(node, candidatesOutArray, argumentCount) {
            if (candidatesOutArray !== undefined || argumentCount !== undefined) {
                return checker.getResolvedSignature(node, candidatesOutArray, argumentCount);
            }
            return resolvedSignature(node);
        },
    };
    cachedCheckers.set(checker, cached);
    cachedCheckers.set(cached, cached);
    return cached;
}
