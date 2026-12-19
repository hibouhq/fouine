class FrameworkExposed {
    object Configure(object policy, string input) {
        policy.AllowAnyOrigin();
        return Html.Raw(input);
    }
}
