// Copyright (C) 2026, All rights reserved by Niobium Microsystems.
// The contents of this file and all related materials provided herein (the
// "Product") may not be used except pursuant to a separate written
// agreement signed by a duly authorized officer of Niobium Microsystems,
// Inc. (a "License Agreement").
// Without limiting the foregoing, you may not, at any time or for any
// reason, directly or indirectly, in whole or in part: (i) copy, modify,
// or create derivative works of the Product; (ii) rent, lease, lend, sell,
// sublicense, assign, distribute, publish, transfer, or otherwise make
// available the Product; (iii) reverse engineer, disassemble, decompile,
// decode, or adapt the Product; or (iv) remove any proprietary notices
// from the Product.
//
// BindingLabelStore: labels by name, replaced by a second set, listed by label, cleared; and
// incomplete(), the check that a label set makes one binding record.

#include "core/binding_labels.hpp"

#include <catch2/catch_test_macros.hpp>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using haze::BindingLabelStore;
using Label = BindingLabelStore::Label;

std::map<std::string, Label> set_of(std::initializer_list<std::pair<const std::string, Label>> l) {
    return {l};
}

} // namespace

TEST_CASE("binding label store: set, replace, find, list, clear", "[unit]") {
    BindingLabelStore store;
    REQUIRE_FALSE(store.find("a").has_value());
    store.set("a", {.label = "input:x", .big_poly = 0});
    store.set("b", {.label = "input:x", .big_poly = 1});
    store.set("c", {.label = "output:y", .big_poly = 0, .output = true});
    REQUIRE(store.find("a").value_or(Label{}).label == "input:x");
    REQUIRE(store.names_of("input:x", "a") == std::vector<std::string>{"b"});
    REQUIRE(store.names_of("output:y", "").size() == 1);
    REQUIRE(store.all().size() == 3);

    store.set("a", {.label = "key:relin", .big_poly = 1});
    REQUIRE(store.find("a").value_or(Label{}).label == "key:relin");
    REQUIRE(store.names_of("input:x", "").size() == 1);

    store.clear();
    REQUIRE(store.all().empty());
    REQUIRE_FALSE(store.find("b").has_value());
}

TEST_CASE("binding label store: incomplete", "[unit]") {
    REQUIRE_FALSE(BindingLabelStore::incomplete({}).has_value());
    REQUIRE_FALSE(
        BindingLabelStore::incomplete(set_of({{"a", {.label = "input:x", .big_poly = 1}},
                                              {"b", {.label = "input:x", .big_poly = 0}},
                                              {"c", {.label = "key:relin", .big_poly = 0}},
                                              {"d", {.label = "key:relin", .big_poly = 1}}}))
            .has_value());

    const auto twice = BindingLabelStore::incomplete(set_of(
        {{"a", {.label = "input:x", .big_poly = 0}}, {"b", {.label = "input:x", .big_poly = 0}}}));
    REQUIRE(twice == "input:x names big polynomial 0 twice");

    const auto gap = BindingLabelStore::incomplete(set_of(
        {{"a", {.label = "input:x", .big_poly = 0}}, {"b", {.label = "input:x", .big_poly = 2}}}));
    REQUIRE(gap == "input:x has no big polynomial 1");

    const auto no_first = BindingLabelStore::incomplete(
        set_of({{"a", {.label = "output:y", .big_poly = 1, .output = true}}}));
    REQUIRE(no_first == "output:y has no big polynomial 0");
}
