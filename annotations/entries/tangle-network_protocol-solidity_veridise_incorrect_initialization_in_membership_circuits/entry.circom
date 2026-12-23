pragma circom 2.0.0;

// The project's own SetMembership, with the parameter of the zkbugs entrypoint.
include "circuits/set/membership.circom";

component main = SetMembership(3);
