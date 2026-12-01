//! Prints how many neighbors the system's table has of each family, and on which interfaces:
//! a check by hand of what the discovery reads of it, on the systems where it does.

#[tokio::main(flavor = "current_thread")]
async fn main() {
    #[cfg(target_vendor = "apple")]
    for v6 in [true, false] {
        match discovery::sys::neighbors(v6).await {
            Ok(table) => {
                let on: std::collections::BTreeSet<&str> =
                    table.iter().map(|entry| entry.on.as_str()).collect();
                let confirmed = table.iter().filter(|entry| entry.confirmed).count();
                println!(
                    "IPv6 {v6}: {} entries, {confirmed} confirmed lately, on {on:?}",
                    table.len()
                );
            }
            Err(error) => println!("IPv6 {v6}: {error}"),
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    println!("the system's table is not read on this system");
}
