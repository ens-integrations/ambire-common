// SPDX-License-Identifier: agpl-3.0
pragma solidity ^0.8.19;

interface IUniversalResolver {
  function reverseWithGateways(
    bytes calldata reverseName,
    uint256 coinType,
    string[] calldata gateways
  ) external view returns (string memory resolvedName, address resolver, address reverseResolver);

  // The registry the ENSv2 hierarchy starts from
  function ROOT_REGISTRY() external view returns (address);
}

// ENSv2 registry. Every name with subnames can have its own one
interface IPermissionedRegistry {
  struct State {
    uint8 status;
    uint64 expiry;
    address latestOwner;
    uint256 tokenId;
    uint256 resource;
  }

  function getSubregistry(string calldata label) external view returns (address);

  function getState(uint256 anyId) external view returns (State memory);
}

interface IBaseRegistrar {
  function nameExpires(uint256 id) external view returns (uint256);

  function GRACE_PERIOD() external view returns (uint256);
}

interface INameWrapper {
  function getData(uint256 id) external view returns (address owner, uint32 fuses, uint64 expiry);
}

contract EnsGetter {
  struct ReverseLookupResult {
    string resolvedName;
    bool hasName;
    // True when the reverse lookup reverted with an EIP-3668 OffchainLookup, meaning the name
    // lives behind a CCIP-read gateway
    // The caller is expected to retry these addresses off-chain
    bool needsOffchainLookup;
  }

  struct ExpiryResult {
    // Registration expiry, in seconds
    uint256 expiry;
    // Grace period, in seconds. 0 on the NameWrapper path (the wrapper expiry has no separate grace)
    uint256 gracePeriod;
    // block.timestamp of the eth_call, so the caller's updatedAt is consistent with the expiry snapshot
    uint256 blockTimestamp;
  }

  // GRACE_PERIOD of the ENSv2 ETHRegistrar
  uint256 constant ENS_V2_GRACE_PERIOD = 28 days;

  // EIP-3668
  bytes4 constant OFFCHAIN_LOOKUP_SELECTOR = 0x556f1830;

  function getNames(
    address universalResolver,
    address[] calldata addresses,
    uint256 coinType,
    string[] calldata gateways
  ) external view returns (ReverseLookupResult[] memory results) {
    uint256 len = addresses.length;
    results = new ReverseLookupResult[](len);

    for (uint256 i = 0; i < len; i++) {
      if (addresses[i] == address(0)) continue;

      try this.getReverseName(universalResolver, addresses[i], coinType, gateways) returns (
        string memory resolvedName
      ) {
        if (bytes(resolvedName).length == 0) continue;

        results[i].resolvedName = resolvedName;
        results[i].hasName = true;
      } catch (bytes memory err) {
        // A missing/invalid reverse record reverts and should not fail the whole batch.
        // An OffchainLookup revert is surfaced so the caller can resolve it off-chain.
        if (err.length >= 4) {
          bytes4 selector;
          assembly {
            selector := mload(add(err, 0x20))
          }
          if (selector == OFFCHAIN_LOOKUP_SELECTOR) results[i].needsOffchainLookup = true;
        }
      }
    }
  }

  function getReverseName(
    address universalResolver,
    address lookupAddress,
    uint256 coinType,
    string[] calldata gateways
  ) external view returns (string memory resolvedName) {
    (resolvedName, , ) = IUniversalResolver(universalResolver).reverseWithGateways(
      abi.encodePacked(lookupAddress),
      coinType,
      gateways
    );
  }

  // Batches ENS expiry calls. Names registered in or migrated to ENSv2 are read from their ENSv2
  // registry, as their ENSv1 expiry is missing or no longer updated. For the rest (including the
  // ENSv1 names that are only reserved in ENSv2) the routing is decided by the caller:
  // - useRegistrar == true: `.eth` 2LD, read from the BaseRegistrar (expiry + separate GRACE_PERIOD).
  // - useRegistrar == false: subnames / non-`.eth` names, read from the NameWrapper (no grace period).
  // `id` is the registrar token id (labelhash of the first label) or the wrapper node (namehash),
  // `labels` are the labels of the name, e.g. ["name", "eth"]
  function getExpiry(
    bool useRegistrar,
    address baseRegistrar,
    address nameWrapper,
    uint256 id,
    address universalResolver,
    string[] calldata labels
  ) external view returns (ExpiryResult memory result) {
    result.blockTimestamp = block.timestamp;

    // Reverts when a subname is in a custom registry that doesn't implement `getState`
    try this.getV2Expiry(universalResolver, labels) returns (uint256 v2Expiry) {
      if (v2Expiry != 0) {
        result.expiry = v2Expiry;
        if (useRegistrar) result.gracePeriod = ENS_V2_GRACE_PERIOD;
        return result;
      }
    } catch {}

    if (useRegistrar) {
      result.expiry = IBaseRegistrar(baseRegistrar).nameExpires(id);
      result.gracePeriod = IBaseRegistrar(baseRegistrar).GRACE_PERIOD();
    } else {
      (, , uint64 wrapperExpiry) = INameWrapper(nameWrapper).getData(id);
      result.expiry = wrapperExpiry;
    }
  }

  // Walks the ENSv2 registries down to the one that holds the name. Returns 0 when nobody has
  // registered the name in ENSv2.
  function getV2Expiry(
    address universalResolver,
    string[] calldata labels
  ) external view returns (uint256) {
    address registry = IUniversalResolver(universalResolver).ROOT_REGISTRY();

    for (uint256 i = labels.length - 1; i > 0; i--) {
      registry = IPermissionedRegistry(registry).getSubregistry(labels[i]);
      if (registry == address(0)) return 0;
    }

    IPermissionedRegistry.State memory state = IPermissionedRegistry(registry).getState(
      uint256(keccak256(bytes(labels[0])))
    );

    // A reserved name has no owner. The owner stays after the expiry, so the grace period is covered
    return state.latestOwner == address(0) ? 0 : state.expiry;
  }
}
