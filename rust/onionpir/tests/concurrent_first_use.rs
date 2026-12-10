//! Many threads construct their first parameters, clients and servers at the
//! same time, as a host with one worker per database does at start-up. This
//! is its own test binary so that nothing has registered the composite
//! modulus's NTT root before the threads start.

use onionpir::{params_info, Client, Server};
use std::sync::{Arc, Barrier};

#[test]
fn first_use_from_many_threads() {
    const THREADS: usize = 16;
    let barrier = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let shape = 200 + i as u64;
                let info = params_info(shape);
                let client = Client::new(shape);
                let mut server = Server::new(shape);
                assert!(server.set_galois_keys(client.id(), &client.galois_keys()));
                assert!(server.set_gsw_key(client.id(), &client.gsw_key()));
                info.num_plaintexts
            })
        })
        .collect();
    for worker in workers {
        assert!(worker.join().expect("a worker panicked") >= 200);
    }
}
