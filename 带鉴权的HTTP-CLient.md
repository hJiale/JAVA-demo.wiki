public class OpenApiClient {

    private static final Logger LOG = LoggerFactory.getLogger(OpenApiClient.class);

    private AccessTokenRefresher refresher;

    public OpenApiClient(String refreshToken) {
        this.refresher = new AccessTokenRefresher(refreshToken);
    }

    public String httpGet(String url, Map<String, String> param) {
        CloseableHttpClient client = HttpClients.createDefault();

        String realUrl = url;
        if (param != null && param.size() > 0) {
            realUrl += "?" + param.entrySet().stream().map(entry -> entry.getKey() + "=" + entry.getValue())
                    .collect(Collectors.joining("&"));
        }

        try {
            String accessToken = refresher.getAccessToken();

            HttpGet get = new HttpGet(realUrl);
            get.setHeader("Content-type", "application/json; charset=utf-8");
            get.setHeader("dp-t", "dcp-zw");
            get.setHeader("Authorization", "jwt " + accessToken);

            HttpResponse response = client.execute(get);
            if (response.getStatusLine().getStatusCode() == 200) {
                return EntityUtils.toString(response.getEntity());
            } else {
                LOG.error("http get fail, url:{}, response:{}", realUrl,
                        EntityUtils.toString(response.getEntity()));
            }
        } catch (Exception e) {
            LOG.error("refreshAccessToken Fail", e);
        } finally {
            try {
                if (client != null) {
                    client.close();
                }
            } catch (IOException e) {
                LOG.error("HttpUtils http client close fail", e);
            }
        }
        return null;
    }

    public String httpPost(String url, Map<String, String> param, String body) {
        CloseableHttpClient client = HttpClients.createDefault();

        String realUrl = url;
        if (param != null && param.size() > 0) {
            realUrl += "?" + param.entrySet().stream().map(entry -> entry.getKey() + "=" + entry.getValue())
                    .collect(Collectors.joining("&"));
        }

        try {
            String accessToken = refresher.getAccessToken();

            HttpPost post = new HttpPost(realUrl);
            post.setHeader("Content-type", "application/json; charset=utf-8");
            post.setHeader("Authorization", "jwt " + accessToken);
            post.setHeader("dp-t", "dcp-zw");

            StringEntity entity = new StringEntity(body, "UTF-8");
            post.setEntity(entity);

            HttpResponse response = client.execute(post);
            if (response.getStatusLine().getStatusCode() == 200) {
                return EntityUtils.toString(response.getEntity());
            } else {
                LOG.error("http post fail, url:{}, response:{}", realUrl,
                        EntityUtils.toString(response.getEntity()));
            }
        } catch (Exception e) {
            LOG.error("refreshAccessToken Fail", e);
        } finally {
            try {
                if (client != null) {
                    client.close();
                }
            } catch (IOException e) {
                LOG.error("HttpUtils http client close fail", e);
            }
        }
        return null;
    }

}


public class AccessTokenRefresher {

    private static final String REFRESH_URL = "";
    private static final Gson GSON = new Gson();

    private String refreshToken;
    private String accessToken;
    private long expireTime = 0;

    public AccessTokenRefresher(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public synchronized String getAccessToken() {
        if (expireTime == 0 || expireTime - System.currentTimeMillis() < DateUtils.MILLIS_PER_HOUR) {
            AccessToken token = refreshAccessToken();
            if (token != null) {
                accessToken = token.getToken();
                expireTime = token.getExpiredAt();
            } else {
                log.warn("refreshAccessToken fail, accessToken is null");
            }
        }
        return accessToken;
    }

    private AccessToken refreshAccessToken() {
        CloseableHttpClient client = HttpClients.createDefault();
        try {
            HttpPost post = new HttpPost(REFRESH_URL);
            post.setHeader("Content-type", "application/json");
            post.setHeader("dp-t", "dcp-zw");

            Map<String, String> body = new HashMap<>();
            body.put("auth", refreshToken);
            StringEntity entity = new StringEntity(JsonUtils.writeValue(body), Charset.forName("UTF-8"));
            post.setEntity(entity);
            HttpResponse response = client.execute(post);
            if (response.getStatusLine().getStatusCode() == 200) {
                DbPassResponseWithAccess access = GSON.fromJson(EntityUtils.toString(response.getEntity()), DbPassResponseWithAccess.class);
                return access.getData();
            } else {
                log.error("refreshAccessToken fail, response:{}", EntityUtils.toString(response.getEntity()));
            }
        } catch (Exception e) {
            log.error("refreshAccessToken Fail", e);
            throw new RuntimeException(e);
        } finally {
            try {
                if (client != null) {
                    client.close();
                }
            } catch (IOException e) {
                log.error("HttpUtils http client close fail", e);
            }
        }
        return null;
    }

    @Data
    @AllArgsConstructor
    private static class DbPassResponseWithAccess {
        public int code;

        public String msg;

        public String requestId;

        public AccessToken data;
    }

    @Data
    @AllArgsConstructor
    private static class AccessToken {
        private String token;
        private long expiredAt;
    }


}
