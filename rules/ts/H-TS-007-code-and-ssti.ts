function badCodeAndSsti(req: any) {
    const code = req.query.expr;
    // ruleid: H-TS-007
    vm.runInNewContext(code);
    const tpl = req.body.tpl;
    // ruleid: H-TS-008
    ejs.render(tpl);
}

function safeSsti(req: any) {
    const num = parseInt(req.query.n);
    // ok: H-TS-008
    ejs.render(num);
}
