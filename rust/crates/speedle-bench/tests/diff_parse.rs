//! Differential test: SPDL statement parsing, Go `pdl.ParsePolicy` /
//! `pdl.ParseRolePolicy` vs Rust `speedle_pdl`. Both the parsed JSON value and
//! the exact error text must match.

mod common;

use speedle_bench::diff::Tally;
use speedle_bench::harness::{run_json, GO_REF};
use speedle_bench::rustref::{parse_one, ParseOut};
use speedle_bench::workload::{generate, ParseIn, Spec};

/// Policy statements, valid and invalid (largely from `pkg/pdl/*_test.go`).
const POLICIES: &[&str] = &[
    "grant user alice get,del res1",
    "GRANT USER alice GET,DEL res1",
    "deny group admins delete /x",
    "grant role manager read /books/book1",
    "grant entity /svc/bot read /data",
    "grant user alice from corp get,put res1, list expr:/docs/.* if a > 1  ",
    "grant (user alice, group devs) read /x",
    "grant user alice, group devs read /x",
    "grant (user a, user b), role c read /x, write /y",
    "deny (user alice from corp, group admins), role owner delete /x if department IN ('grant')",
    "grant entity 'grant' read /x",
    "grant group USER read /x",
    "grant group roles read,update grants if user_name == 'role' && x in ('user', 'deny')",
    "grant user  user_bool_equal1   get,del res_equal1 if x == false",
    "grant user a read /x if amount > 1 && Grant(x)",
    "grant user a read /x if amount > 1.5 && name =~ '^role'",
    "grant user a read /x if request_user == 'in' && [user.name] == 'x'",
    "grant user a read /x if role == 'admin'",
    "grant user a read /x if [user] == 'bob'",
    "grant user a read /x if Entity > 1",
    "grant user a read /x, write 'in'",
    "grant user a read,From /x",
    "grant user a read /x if IsSubSet(s, ('BJ','SH')) && Sqrt(x) > 2",
    "grant user a read /x if (a & 2) == 2 && (a | 1) == 3",
    "grant user a read /x if request_time > '2017-01-02T00:00:00-00:00'",
    "grant user a read /x if a in (1, 2, 3) || b != 'x'",
    "grant user a read /x if !(a=~'^get.*')",
    "grant user a read /x if (missing ?? a) == 2",
    "grant user a read expr:/x/[0-9]+",
    "grant user 'alice smith' read '/a b/c'",
    "grant user alice approve /data1 if amount <= 100\n",
    "grant user alice read /x if x =~ '['",
    // invalid
    "grant x",
    "grant user",
    "grant user a",
    "grant user a,",
    "grant user a, ",
    "grant user a get",
    "grant user a get, r",
    "grant user a get r,",
    "grant user a get r, list",
    "grant user a get r if ",
    "grant ",
    "grant (",
    "grant ( ",
    "grant ()",
    "grant (user a",
    "grant (user a,",
    "grant (user a user b) get r",
    "grant (user a, nobody) get r",
    "grant user a, nobody get r",
    "grant user a, nobody r",
    "grant thing a get r",
    "grant user a from",
    "grant user a from on read /x",
    "grant user a read entity",
    "grant user a read /x, if /y",
    "grant user role read /x",
    "grant user alice approve /data1 if amount <=",
    "grant user alice approve /data1 if amount <=\n",
    "grant user ...",
    "deny user ...",
    "permit user a read /x",
    "",
    "   ",
];

/// Role-policy statements, valid and invalid.
const ROLE_POLICIES: &[&str] = &[
    "grant user william role manager",
    "GRANT USER william manager",
    "grant user bob role1 on res if a > 1",
    "grant role manager employee",
    "deny role user manager",
    "deny entity bot reader",
    "grant group devs developer on /code, expr:/repo/.*",
    "grant user alice role admin, ROLE ops on /books, expr:/role/.* if inGroup(x)",
    "grant user alice, group devs role admin, role ops on res1, expr:/x/.* if b == 'c'",
    "grant (user a, group b) manager",
    "grant user a from corp manager",
    "grant user a manager if [from] > 1",
    "grant user temp role1 if shift == 'day' && hour < 18",
    // invalid
    "grant user a manager on user",
    "grant user a manager, 'if'",
    "grant user a role group",
    "grant user a role role",
    "grant user a role",
    "grant user a r on res,",
    "grant user a r,",
    "grant user a",
    "grant user",
    "grant user alice manager on /x if (a > 1",
    "grant user alice manager on /x if (a > 1\n",
    "grant role",
    "allow user a manager",
    "",
];

#[test]
fn spdl_parsing_matches_go() {
    let go = common::GoBins::build(&[GO_REF]);
    let mut inputs: Vec<ParseIn> = POLICIES.iter().map(|s| ParseIn::policy(*s)).collect();
    inputs.extend(ROLE_POLICIES.iter().map(|s| ParseIn::role_policy(*s)));
    // Every distinct statement shape used by the benchmark workloads.
    inputs.extend(generate(&Spec { policies: 20, users_per_role: 3, cases: 0, new_policies: 0, seed: 1 }).parse);

    let go_out: Vec<ParseOut> = run_json(&go.bin("goref"), &["parse"], &inputs).expect("goref parse");
    assert_eq!(go_out.len(), inputs.len());

    let mut tally = Tally::new("spdl-parse");
    let (mut ok, mut errs) = (0, 0);
    for (input, go) in inputs.iter().zip(&go_out) {
        let rust = parse_one(input);
        if go.ok {
            ok += 1
        } else {
            errs += 1
        }
        tally.check(&format!("{} {:?}", input.kind, input.text), go, &rust);
    }
    println!("spdl-parse corpus: {ok} valid, {errs} invalid statements (per Go)");
    assert!(ok > 30 && errs > 30, "corpus should exercise both outcomes");
    tally.finish();
}
