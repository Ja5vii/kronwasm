// SPDX-License-Identifier: Apache-2.0
use kron_format::*;
use proptest::prelude::*;

fn snapshot(input: Vec<u8>, memory: Vec<u8>) -> Snapshot {
    Snapshot {
        manifest: Manifest { abi_version: 1, engine: "test".into(), fuel_limit: 1, max_memory: 65536, fault_plan: String::new() },
        module: vec![0, 97, 115, 109],
        input,
        network: vec![],
        logs: vec![],
        final_state: FinalState { outcome: "ok:0".into(), fuel_used: 1, memory, checkpoints: vec![] },
    }
}

proptest! {
    #[test]
    fn roundtrip(input in proptest::collection::vec(any::<u8>(), 0..256),
                 memory in proptest::collection::vec(any::<u8>(), 0..10_000)) {
        let c = snapshot(input, memory);
        let key = SigningKey::from_bytes(&[7; 32]);
        let (decoded, signer) = Snapshot::decode(&c.encode(Some(&key))).unwrap();
        prop_assert_eq!(decoded, c);
        prop_assert_eq!(signer, Some(key.verifying_key().to_bytes()));
    }

    #[test]
    fn any_bit_flip_is_rejected(pos in any::<prop::sample::Index>(), bit in 0u8..8, signed in any::<bool>()) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut data = snapshot(vec![1, 2, 3], vec![9; 100]).encode(signed.then_some(&key));
        let i = pos.index(data.len());
        // El campo `minor` queda cubierto por el checksum de archivo.
        data[i] ^= 1 << bit;
        prop_assert!(Snapshot::decode(&data).is_err());
    }

    #[test]
    fn truncation_is_rejected(cut in any::<prop::sample::Index>()) {
        let data = snapshot(vec![1], vec![1]).encode(None);
        prop_assert!(Snapshot::decode(&data[..cut.index(data.len())]).is_err());
    }

    #[test]
    fn garbage_never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Snapshot::decode(&data);
        let _ = Snapshot::decode(&[b"KRONWASM\x01\x00\x00\x00".as_slice(), &data].concat());
    }
}
