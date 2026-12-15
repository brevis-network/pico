use pico_vm::machine::logger::setup_logger;

pub(super) fn init() {
    setup_logger();
    distributed_vm::announce_backend();

    // A panicked worker leaves other stages blocked on channels or barriers. EthProofs
    // could even keep answering CheckHealth on its gRPC port. Report the panic and exit.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(101);
    }));

    // Resolve the replay engine after registering AOT so that an unsupported selection
    // fails before prewarming the prover or opening the gRPC port.
    distributed_vm::init_optional_aot();
    distributed_vm::mle::replay_workers();
}
