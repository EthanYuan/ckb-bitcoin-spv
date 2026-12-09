use std::{cell::RefCell, collections::VecDeque, num::NonZeroUsize};

use btc_ckb_offchain::rpc::{Rpc, RpcError};
use btc_ckb_offchain::spv::{Error, ProofClient, ProofRequest, ServiceProof};
use btc_ckb_testkit::mainnet_100801;
use ckb_bitcoin_spv_verifier::types::{packed, prelude::*};
use ckb_jsonrpc_types::{JsonBytes, OutPoint, Script};
use ckb_types::prelude::Entity as CkbEntity;
use serde_json::{json, Value};

struct Replay(RefCell<VecDeque<(&'static str, Value, Value)>>);

impl Replay {
    fn new(calls: Vec<(&'static str, Value, Value)>) -> Self {
        Self(RefCell::new(calls.into()))
    }

    fn done(&self) {
        assert!(self.0.borrow().is_empty());
    }
}

impl Rpc for Replay {
    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let (expected_method, expected_params, reply) = self.0.borrow_mut().pop_front().unwrap();
        assert_eq!((method, params), (expected_method, expected_params));
        Ok(reply)
    }
}

fn script(tag: u8) -> Script {
    serde_json::from_value(json!({
        "code_hash": format!("0x{}", "ab".repeat(32)), "hash_type": "type", "args": format!("0x{tag:02x}")
    })).unwrap()
}

fn point(tag: u8) -> OutPoint {
    serde_json::from_value(json!({"tx_hash":format!("0x{}", hex::encode([tag;32])),"index":"0x1"}))
        .unwrap()
}

fn instance_hash(script: &Script) -> [u8; 32] {
    let packed: ckb_types::packed::Script = script.clone().into();
    packed.calc_script_hash().as_slice().try_into().unwrap()
}

fn requests() -> Vec<ProofRequest> {
    (0..=1)
        .map(|index| {
            ProofRequest::new(
                &mainnet_100801(index).transaction,
                100_801,
                index,
                if index == 0 { 0 } else { 2 },
            )
            .unwrap()
        })
        .collect()
}

fn proof(point: &OutPoint, index: u32) -> ServiceProof {
    ServiceProof {
        spv_client: point.clone(),
        proof: JsonBytes::from_vec(mainnet_100801(index).proof.as_slice().to_vec()),
    }
}

fn call_for(
    requests_for_block: &ProofRequest,
    depth: u32,
    outpoint: &OutPoint,
) -> (&'static str, Value, Value) {
    (
        "getTxProof",
        json!([
            requests_for_block.txid.to_string(),
            requests_for_block.index,
            depth
        ]),
        serde_json::to_value(proof(outpoint, requests_for_block.index)).unwrap(),
    )
}

fn cell(script: &Script, bytes: &[u8]) -> Value {
    let hash = ckb_types::packed::CellOutput::calc_data_hash(bytes);
    json!({"status":"live","cell":{"output":{"capacity":"0x1234","lock":script,"type":script},
        "data":{"content":format!("0x{}",hex::encode(bytes)),"hash":format!("0x{}",hex::encode(hash.as_slice()))}}})
}

fn live(outpoint: &OutPoint, value: Value) -> (&'static str, Value, Value) {
    ("get_live_cell", json!([outpoint, true]), value)
}

#[test]
fn section_4_2_fetches_both_real_proofs_from_the_same_live_client_after_rotation() {
    let (first_point, second_point) = (point(1), point(2));
    let registered = script(1);
    let requests_for_block = requests();
    let service = Replay::new(vec![
        call_for(&requests_for_block[0], 2, &first_point),
        call_for(&requests_for_block[1], 2, &second_point),
        call_for(&requests_for_block[0], 2, &second_point),
        call_for(&requests_for_block[1], 2, &second_point),
    ]);
    let chain = Replay::new(vec![live(
        &second_point,
        cell(&registered, mainnet_100801(0).client.as_slice()),
    )]);
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    let result = client
        .fetch(&service, &requests_for_block, NonZeroUsize::new(2).unwrap())
        .unwrap();
    assert_eq!(result.client, second_point);
    assert_eq!(result.tip_height, 100_803);
    assert_eq!(
        result.proofs,
        vec![proof(&second_point, 0).proof, proof(&second_point, 1).proof]
    );
    chain.done();
    service.done();
}

#[test]
fn section_4_2_one_spent_client_retries_all_proofs_with_a_fresh_outpoint() {
    let (first_point, second_point) = (point(1), point(2));
    let registered = script(1);
    let requests_for_block = requests();
    let service = Replay::new(vec![
        call_for(&requests_for_block[1], 2, &first_point),
        call_for(&requests_for_block[1], 2, &second_point),
    ]);
    let chain = Replay::new(vec![
        live(&first_point, json!({"status":"dead","cell":null})),
        live(
            &second_point,
            cell(&registered, mainnet_100801(1).client.as_slice()),
        ),
    ]);
    let result = ProofClient::new(&chain, registered.clone(), instance_hash(&registered))
        .unwrap()
        .fetch(
            &service,
            &requests_for_block[1..],
            NonZeroUsize::new(2).unwrap(),
        )
        .unwrap();
    assert_eq!(result.client, second_point);
    chain.done();
    service.done();
}

#[test]
fn section_4_2_checks_the_registered_instance_cell_encoding_and_requested_proof() {
    let first_point = point(1);
    let registered = script(1);
    let requests_for_block = requests();
    assert!(matches!(
        ProofClient::new(&Replay::new(vec![]), registered.clone(), [0; 32]),
        Err(Error::WrongInstance)
    ));
    let client_data = mainnet_100801(1).client;
    for (response, rpc_reply, kind) in [
        (
            cell(&script(2), client_data.as_slice()),
            proof(&first_point, 1),
            "instance",
        ),
        (
            cell(&registered, packed::SpvInfo::default().as_slice()),
            proof(&first_point, 1),
            "encoding",
        ),
        (
            cell(&registered, client_data.as_slice()),
            proof(&first_point, 0),
            "position",
        ),
        (
            cell(&registered, client_data.as_slice()),
            ServiceProof {
                spv_client: first_point.clone(),
                proof: JsonBytes::from_vec(vec![1, 2]),
            },
            "encoding",
        ),
    ] {
        let chain = Replay::new(vec![live(&first_point, response)]);
        let service = Replay::new(vec![(
            "getTxProof",
            json!([requests_for_block[1].txid.to_string(), 1, 2]),
            serde_json::to_value(rpc_reply).unwrap(),
        )]);
        let binding =
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
        let fail = binding
            .fetch(&service, &requests_for_block[1..], NonZeroUsize::MIN)
            .unwrap_err();
        match kind {
            "instance" => assert!(matches!(fail, Error::WrongInstance)),
            "position" => assert!(matches!(fail, Error::WrongPosition)),
            _ => assert!(matches!(fail, Error::InvalidClient | Error::InvalidProof)),
        }
    }
}

#[test]
fn section_4_2_rejects_the_wrong_txid_and_insufficient_verified_depth() {
    let registered = script(1);
    let first_point = point(1);
    let requests_for_block = requests();
    for which in [0, 1] {
        let input = if which == 0 {
            &mainnet_100801(0).transaction
        } else {
            &mainnet_100801(1).transaction
        };
        let depth = if which == 0 { 2 } else { 3 };
        let r = ProofRequest::new(input, 100_801, 1, depth).unwrap();
        let service = Replay::new(vec![(
            "getTxProof",
            json!([r.txid.to_string(), 1, depth]),
            serde_json::to_value(proof(&first_point, 1)).unwrap(),
        )]);
        let chain = Replay::new(vec![live(
            &first_point,
            cell(&registered, mainnet_100801(0).client.as_slice()),
        )]);
        assert!(matches!(
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered))
                .unwrap()
                .fetch(&service, &[r], NonZeroUsize::MIN),
            Err(Error::InvalidProof)
        ));
    }
    let mut overflow = requests_for_block[1].clone();
    overflow.height = u32::MAX;
    let blank = Replay::new(vec![]);
    let client = ProofClient::new(&blank, registered.clone(), instance_hash(&registered)).unwrap();
    assert!(matches!(
        client.fetch(&blank, &[overflow], NonZeroUsize::MIN),
        Err(Error::HeightOverflow)
    ));
    assert!(matches!(
        client.fetch(&blank, &[], NonZeroUsize::MIN),
        Err(Error::NoTransactions)
    ));
}

fn indexed(registered: &Script, p: &OutPoint, data: &[u8]) -> Value {
    let v = cell(registered, data);
    json!({"output":v["cell"]["output"],"out_point":p,"output_data":v["cell"]["data"]["content"]})
}

fn page(
    registered: &Script,
    cursor: Option<&str>,
    objects: Vec<Value>,
    next: &str,
) -> (&'static str, Value, Value) {
    let mut params = json!([{"script":registered,"script_type":"type","script_search_mode":"exact","with_data":true},"asc","0x40"]);
    if let Some(next_cursor) = cursor {
        params.as_array_mut().unwrap().push(json!(next_cursor));
    }
    (
        "get_cells",
        params,
        json!({"objects":objects,"last_cursor":next}),
    )
}

#[test]
fn section_4_2_checks_targeted_proofs_for_other_eligible_live_clients() {
    let registered = script(1);
    let (first_point, second_point, info) = (point(11), point(12), point(13));
    let fx = mainnet_100801(0);
    let data = fx.client.as_slice();
    let chain = Replay::new(vec![
        page(
            &registered,
            None,
            vec![
                indexed(&registered, &first_point, data),
                indexed(&registered, &info, packed::SpvInfo::default().as_slice()),
            ],
            "0x01",
        ),
        page(
            &registered,
            Some("0x01"),
            vec![indexed(&registered, &second_point, data)],
            "0x02",
        ),
        page(&registered, Some("0x02"), vec![], "0x02"),
        live(&second_point, cell(&registered, data)),
    ]);
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    let result = client
        .alternatives(&requests(), |target, r, depth| {
            assert_eq!(depth, 2);
            Ok(if target == &second_point {
                Some(proof(&second_point, r.index))
            } else {
                None
            })
        })
        .unwrap();
    assert_eq!(result.unavailable, [first_point]);
    assert_eq!(result.verified.len(), 1);
    assert_eq!(result.verified[0].client, second_point);
    assert_eq!(result.verified[0].proofs.len(), 2);
    chain.done();
}

#[test]
fn section_4_2_wrong_target_or_spent_alternative_is_not_usable() {
    let registered = script(1);
    let (first_point, second_point) = (point(1), point(2));
    let data = mainnet_100801(0).client;
    for spent in [false, true] {
        let mut reads = vec![
            page(
                &registered,
                None,
                vec![indexed(&registered, &first_point, data.as_slice())],
                "0x01",
            ),
            page(&registered, Some("0x01"), vec![], "0x01"),
        ];
        if spent {
            reads.push(live(&first_point, json!({"cell":null,"status":"unknown"})));
        }
        let chain = Replay::new(reads);
        let r = ProofClient::new(&chain, registered.clone(), instance_hash(&registered))
            .unwrap()
            .alternatives(&requests(), |_, r, _| {
                Ok(Some(proof(
                    if spent { &first_point } else { &second_point },
                    r.index,
                )))
            })
            .unwrap();
        assert!(r.verified.is_empty());
        assert_eq!(r.unavailable.as_slice(), std::slice::from_ref(&first_point));
        chain.done();
    }
}

#[test]
fn section_4_2_minimum_depth_is_aligned_to_the_same_target_height() {
    let requests_for_block = requests();
    let first_point = point(1);
    let registered = script(1);
    let mut earlier = requests_for_block[0].clone();
    earlier.height -= 1;
    let service = Replay::new(vec![
        call_for(&earlier, 3, &first_point),
        call_for(&requests_for_block[1], 2, &first_point),
    ]);
    let chain = Replay::new(vec![live(
        &first_point,
        cell(&registered, mainnet_100801(0).client.as_slice()),
    )]);
    let result = ProofClient::new(&chain, registered.clone(), instance_hash(&registered))
        .unwrap()
        .fetch(
            &service,
            &[earlier, requests_for_block[1].clone()],
            NonZeroUsize::MIN,
        );
    assert!(matches!(result, Err(Error::WrongPosition)));
    service.done();
    chain.done();
}

#[test]
fn section_4_2_compares_verified_proof_sizes_at_two_real_client_tips() {
    use bitcoin::consensus::deserialize;
    use ckb_bitcoin_spv_prover::DummyService;
    use ckb_bitcoin_spv_verifier::types::core;

    let headers: Vec<core::Header> =
        include_str!("../../../vectors/spv-mainnet/100800-100803.headers.hex")
            .lines()
            .map(|h| deserialize(&hex::decode(h).unwrap()).unwrap())
            .collect();
    let mut earlier_chain = DummyService::bootstrap(100_800, headers[0]).unwrap();
    earlier_chain.update(vec![headers[1]]).unwrap();
    let early: packed::SpvClient = earlier_chain.tip_client().pack();
    let early_nodes = earlier_chain
        .generate_header_proof(100_801)
        .unwrap()
        .unwrap();
    let later = mainnet_100801(0).client;
    let early_point = point(10);
    let late_point = point(11);
    let registered = script(1);
    let chain = Replay::new(vec![
        page(
            &registered,
            None,
            vec![
                indexed(&registered, &late_point, later.as_slice()),
                indexed(&registered, &early_point, early.as_slice()),
            ],
            "0x01",
        ),
        page(&registered, Some("0x01"), vec![], "0x01"),
        live(&late_point, cell(&registered, later.as_slice())),
        live(&early_point, cell(&registered, early.as_slice())),
    ]);
    let mut transactions = requests();
    for tx in &mut transactions {
        tx.minimum_depth = 0;
    }
    let results = ProofClient::new(&chain, registered.clone(), instance_hash(&registered))
        .unwrap()
        .alternatives(&transactions, |outpoint, request, _| {
            let mut p = mainnet_100801(request.index).proof;
            if outpoint == &early_point {
                p = p
                    .as_builder()
                    .header_proof(early_nodes.clone().pack())
                    .build();
            }
            Ok(Some(ServiceProof {
                spv_client: outpoint.clone(),
                proof: JsonBytes::from_vec(p.as_slice().to_vec()),
            }))
        })
        .unwrap();
    assert!(results.unavailable.is_empty());
    assert_eq!(results.verified.len(), 2);
    assert_eq!(results.verified[0].client, early_point);
    assert_eq!(results.verified[1].client, late_point);
    assert!(
        results.verified[0].proofs[0].as_bytes().len()
            < results.verified[1].proofs[0].as_bytes().len()
    );
    chain.done();

    let filtered = Replay::new(vec![
        page(
            &registered,
            None,
            vec![
                indexed(&registered, &early_point, early.as_slice()),
                indexed(&registered, &late_point, later.as_slice()),
            ],
            "0x01",
        ),
        page(&registered, Some("0x01"), vec![], "0x01"),
        live(&late_point, cell(&registered, later.as_slice())),
    ]);
    let result = ProofClient::new(&filtered, registered.clone(), instance_hash(&registered))
        .unwrap()
        .alternatives(&requests(), |outpoint, request, _| {
            assert_eq!(outpoint, &late_point);
            Ok(Some(proof(outpoint, request.index)))
        })
        .unwrap();
    assert_eq!(result.verified.len(), 1);
    filtered.done();
}

#[test]
fn section_4_2_reports_exhausted_attempts_and_stalled_indexer_pagination() {
    let registered = script(1);
    let txs = requests();
    let first = point(1);
    let second = point(2);
    let service = Replay::new(vec![
        call_for(&txs[0], 2, &first),
        call_for(&txs[1], 2, &second),
    ]);
    let info = indexed(&registered, &first, packed::SpvInfo::default().as_slice());
    let chain = Replay::new(vec![
        page(&registered, None, vec![info.clone()], "0x01"),
        page(&registered, Some("0x01"), vec![info], "0x01"),
    ]);
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    assert!(matches!(
        client.fetch(&service, &txs, NonZeroUsize::MIN),
        Err(Error::NoCommonClient)
    ));
    assert!(matches!(
        client.alternatives(&txs, |_, _, _| unreachable!()),
        Err(Error::InvalidCursor)
    ));
    service.done();
    chain.done();
}

#[test]
fn section_4_2_consecutive_coinbases_use_the_tail_depth_and_reject_a_repeated_height() {
    let first = mainnet_100801(0);
    let second = btc_ckb_testkit::mainnet_100802_coinbase();
    assert_eq!(first.client.as_slice(), second.client.as_slice());
    let reqs = [
        ProofRequest::new(&first.transaction, 100_801, 0, 0).unwrap(),
        ProofRequest::new(&second.transaction, 100_802, 0, 1).unwrap(),
    ];
    let tip = point(8);
    let registered = script(1);
    for repeat in [false, true] {
        let mut tail = call_for(&reqs[1], 1, &tip);
        let expected = JsonBytes::from_vec(second.proof.as_slice().to_vec());
        if !repeat {
            tail.2 = serde_json::to_value(ServiceProof {
                spv_client: tip.clone(),
                proof: expected.clone(),
            })
            .unwrap();
        }
        let service = Replay::new(vec![call_for(&reqs[0], 2, &tip), tail]);
        let chain = Replay::new(vec![live(&tip, cell(&registered, first.client.as_slice()))]);
        let client =
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
        let result = client.fetch(&service, &reqs, NonZeroUsize::new(1).unwrap());
        if repeat {
            assert!(matches!(result, Err(Error::WrongPosition)));
        } else {
            let result = result.unwrap();
            assert_eq!(result.tip_height, 100_803);
            assert_eq!(result.client, tip);
            assert_eq!(result.proofs, vec![proof(&tip, 0).proof, expected]);
        }
        service.done();
        chain.done();
    }
}

fn info_page(registered: &Script, objects: Vec<Value>) -> (&'static str, Value, Value) {
    let query = json!({
        "script": registered,
        "script_type": "type",
        "script_search_mode": "exact",
        "filter": {"output_data_len_range": ["0x1", "0x2"]},
        "with_data": true,
    });
    (
        "get_cells",
        json!([query, "asc", "0x2"]),
        json!({"objects": objects, "last_cursor": "0x01"}),
    )
}

fn creation_header() -> ckb_jsonrpc_types::HeaderView {
    ckb_types::core::HeaderBuilder::default()
        .timestamp(ckb_types::packed::Uint64::from(1_700_000_000_789u64))
        .build()
        .into()
}

fn info_calls(registered: &Script, out_point: &OutPoint) -> Vec<(&'static str, Value, Value)> {
    let header = creation_header();
    vec![
        info_page(registered, vec![indexed(registered, out_point, &[7])]),
        (
            "get_transaction",
            json!([out_point.tx_hash, "0x1"]),
            json!({"transaction": null, "tx_status": {"status": "committed", "block_hash": header.hash}}),
        ),
        ("get_header", json!([header.hash]), json!(header)),
        live(out_point, cell(registered, &[7])),
    ]
}

#[test]
fn section_4_2_reads_the_live_info_outpoint_and_its_creation_header() {
    let registered = script(1);
    let out_point = point(3);
    let chain = Replay::new(info_calls(&registered, &out_point));
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    let info = client.info_cell().unwrap();
    assert_eq!(info.out_point, out_point);
    assert_eq!(info.block_hash, creation_header().hash);
    assert_eq!(info.timestamp_ms, 1_700_000_000_789);
    chain.done();
}

#[test]
fn section_4_2_rejects_missing_ambiguous_and_misidentified_info_cells() {
    let registered = script(1);
    let out_point = point(3);
    for objects in [
        vec![],
        vec![
            indexed(&registered, &out_point, &[0]),
            indexed(&registered, &point(4), &[0]),
        ],
        vec![indexed(
            &registered,
            &out_point,
            mainnet_100801(0).client.as_slice(),
        )],
        vec![indexed(&registered, &out_point, &[])],
    ] {
        let chain = Replay::new(vec![info_page(&registered, objects)]);
        let client =
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
        assert!(matches!(client.info_cell(), Err(Error::InvalidInfo)));
    }
    let chain = Replay::new(vec![info_page(
        &registered,
        vec![indexed(&script(9), &out_point, &[7])],
    )]);
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    assert!(matches!(client.info_cell(), Err(Error::WrongInstance)));
}

#[test]
fn section_4_2_rechecks_the_indexed_info_after_loading_the_header() {
    let registered = script(1);
    let out_point = point(3);
    for reply in [
        json!({"status":"dead","cell":null}),
        json!({"status":"unknown","cell":null}),
        cell(&registered, &[8]),
        cell(&registered, mainnet_100801(0).client.as_slice()),
    ] {
        let mut calls = info_calls(&registered, &out_point);
        calls[3] = live(&out_point, reply);
        let chain = Replay::new(calls);
        let client =
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
        assert!(matches!(client.info_cell(), Err(Error::InvalidInfo)));
        chain.done();
    }
    let mut calls = info_calls(&registered, &out_point);
    calls[3] = live(&out_point, cell(&script(9), &[7]));
    let chain = Replay::new(calls);
    let client = ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
    assert!(matches!(client.info_cell(), Err(Error::WrongInstance)));
}

#[test]
fn section_4_2_requires_the_committed_block_hash_and_matching_header_bytes() {
    let registered = script(1);
    let out_point = point(3);
    let header = json!(creation_header());
    let mut wrong_hash = header.clone();
    wrong_hash["hash"] = json!(point(8).tx_hash);
    let mut changed_time = header.clone();
    changed_time["timestamp"] = json!("0x5");
    for (index, result) in [
        (1, Value::Null),
        (
            1,
            json!({"tx_status":{"status":"pending","block_hash":header["hash"]}}),
        ),
        (
            1,
            json!({"tx_status":{"status":"committed","block_hash":null}}),
        ),
        (2, Value::Null),
        (2, wrong_hash),
        (2, changed_time),
    ] {
        let mut calls = info_calls(&registered, &out_point);
        calls[index].2 = result;
        let chain = Replay::new(calls);
        let client =
            ProofClient::new(&chain, registered.clone(), instance_hash(&registered)).unwrap();
        assert!(matches!(client.info_cell(), Err(Error::CreationHeader)));
    }
}
