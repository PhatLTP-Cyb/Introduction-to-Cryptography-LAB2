//! Chay client: `cargo run --bin client -- <lenh> ...` (xem `securenotes::client`).

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match securenotes::client::run(&args) {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
