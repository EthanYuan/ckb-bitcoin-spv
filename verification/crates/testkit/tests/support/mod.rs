use ckb_testtool::{
    ckb_script::{ScriptError, TransactionScriptError},
    ckb_types::{bytes::Bytes, core::TransactionView},
    context::Context,
};

pub fn contract(variable: &str) -> Bytes {
    let path = std::env::var_os(variable).expect("run make check to build the CKB test contracts");
    std::fs::read(path).unwrap().into()
}

pub fn verify(context: &Context, tx: &TransactionView) -> Result<u64, i8> {
    context.verify_tx(tx, 100_000_000).map_err(|err| {
        let script = err
            .root_cause()
            .downcast_ref::<TransactionScriptError>()
            .unwrap_or_else(|| panic!("unexpected CKB error: {err}"));
        match script.script_error() {
            ScriptError::ValidationFailure(_, code) => *code,
            other => panic!("unexpected VM error: {other}"),
        }
    })
}
