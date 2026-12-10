//! Time one query against tables of several sizes, and fit what a key switch
//! (query expansion), an external product (RGSW conversion and the later
//! dimensions) and one plaintext of the first dimension cost on this machine.
//!
//! The number of each operation in a query follows from the table shape:
//!
//! ```text
//! leaves          u = fst_dim + l_ep * (dims - 1)
//! key switches    sum over the tree levels j = 1..h of ceil(u / 2^j)
//! ext. products   l_ep * (dims - 1)   conversion of the selectors
//!                 + other_dim - 1     the multiplexer tree
//! first dimension fst_dim * other_dim plaintexts
//! ```
//!
//! Usage: `cargo run --release -p onionpir --example stage_costs [-- reps [entries...]]`

use onionpir::{params_id, params_info, Client, Server};
use std::time::Instant;

/// `key=value` of the parameter identity string.
fn param(id: &str, key: &str) -> u64 {
    id.split(';')
        .find_map(|field| field.strip_prefix(key)?.strip_prefix('='))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("{key} is not in {id}"))
}

/// Least squares for `y = X beta` by the normal equations (X has few columns).
fn least_squares(rows: &[Vec<f64>], y: &[f64]) -> Vec<f64> {
    let n = rows[0].len();
    let mut a = vec![vec![0.0f64; n + 1]; n];
    for (row, &target) in rows.iter().zip(y) {
        for i in 0..n {
            for j in 0..n {
                a[i][j] += row[i] * row[j];
            }
            a[i][n] += row[i] * target;
        }
    }
    for col in 0..n {
        let pivot = (col..n)
            .max_by(|&p, &q| a[p][col].abs().total_cmp(&a[q][col].abs()))
            .unwrap();
        a.swap(col, pivot);
        for row in 0..n {
            if row != col {
                let factor = a[row][col] / a[col][col];
                for k in col..=n {
                    a[row][k] -= factor * a[col][k];
                }
            }
        }
    }
    (0..n).map(|i| a[i][n] / a[i][i]).collect()
}

fn main() {
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("arguments are integers"))
        .collect();
    let reps = args.first().copied().unwrap_or(5) as usize;
    let sizes: Vec<u64> = if args.len() > 1 {
        args[1..].to_vec()
    } else {
        vec![40, 100, 180, 256, 600, 1500, 4512, 9000, 16348, 40000]
    };

    let id = params_id();
    let (l_ep, height) = (param(&id, "l_ep"), param(&id, "tree_height"));
    println!("{id}");
    println!("entries   num_pt  fst  other  dims  key_sw  conv_ep  mux_row   ms/query (min of {reps})");

    let mut rows = Vec::new();
    let mut times = Vec::new();
    for &entries in &sizes {
        let info = params_info(entries);
        let (fst, other) = (info.fst_dim_sz, info.other_dim_sz);
        let dims = 1 + if other > 1 { 64 - (other - 1).leading_zeros() as u64 } else { 0 };
        let leaves = fst + l_ep * (dims - 1);
        let key_switches: u64 = (1..=height).map(|j| leaves.div_ceil(1 << j)).sum();
        let conv_ep = l_ep * (dims - 1);
        let mux_rows = other - 1;

        let mut server = Server::new(entries);
        server.gen_data(&[0]);
        let client = Client::new(entries);
        let client_id = client.id();
        assert!(server.set_galois_keys(client_id, &client.galois_keys()));
        assert!(server.set_gsw_key(client_id, &client.gsw_key()));
        let query = client.generate_query(info.num_plaintexts - 1);
        let mut best = f64::INFINITY;
        for _ in 0..=reps {
            let started = Instant::now();
            let response = server.answer_query(client_id, &query);
            assert!(!response.is_empty());
            best = best.min(started.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "{entries:>7} {:>8} {fst:>4} {other:>6} {dims:>5} {key_switches:>7} {conv_ep:>8} {mux_rows:>8} {best:>10.2}",
            info.num_plaintexts
        );
        rows.push(vec![key_switches as f64, conv_ep as f64, mux_rows as f64, info.num_plaintexts as f64]);
        times.push(best);
    }

    if rows.len() >= 6 {
        let fit = least_squares(&rows, &times);
        println!(
            "fit: key switch {:.3} ms, conv ext. prod. {:.3} ms, other-dim row {:.3} ms, first dim {:.2} us/pt",
            fit[0],
            fit[1],
            fit[2],
            fit[3] * 1e3,
        );
        println!("key switch / conv ext. prod. = {:.2}, other-dim row / conv ext. prod. = {:.2}", fit[0] / fit[1], fit[2] / fit[1]);
        let worst = rows
            .iter()
            .zip(&times)
            .map(|(row, &t)| (row.iter().zip(&fit).map(|(x, b)| x * b).sum::<f64>() - t).abs() / t)
            .fold(0.0, f64::max);
        println!("largest relative residual {:.1}%", worst * 100.0);
    }
}
