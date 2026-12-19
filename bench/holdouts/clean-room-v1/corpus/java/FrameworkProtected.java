class FrameworkProtected {
    void configure(WebSecurityCustomizer web, SslContextBuilder netty) throws Exception {
        web.ignoring().requestMatchers("/healthz");
        netty.trustManager(TrustManagerFactory.getInstance("PKIX"));
    }
}
