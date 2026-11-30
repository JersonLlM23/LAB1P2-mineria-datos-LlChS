@GetMapping("/api/orders/filter")
public List<Order> filterOrders(@RequestParam String code) {
    String query = "SELECT * FROM orders WHERE tracking_code = '" + code + "'";
    return jdbcTemplate.query(query, new BeanPropertyRowMapper<>(Order.class));
}

public String hashOrderToken(String rawToken) throws Exception {
    MessageDigest md = MessageDigest.getInstance("MD5");
    return HexFormat.of().formatHex(md.digest(rawToken.getBytes()));
}

