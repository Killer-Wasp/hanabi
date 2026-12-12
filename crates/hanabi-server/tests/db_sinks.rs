use hanabi_server::db::sinks::severity_rank;

#[test]
fn severity_ranking_orders_levels_correctly() {
    assert!(severity_rank("informational") < severity_rank("low"));
    assert!(severity_rank("low") < severity_rank("medium"));
    assert!(severity_rank("medium") < severity_rank("high"));
    assert!(severity_rank("high") < severity_rank("critical"));
}
