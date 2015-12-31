### Bug #1
```java
private static Connection getHsqldbConnection(String user, WebgoatContext context) throws ClassNotFoundException, SQLException
{
	String url = context.getDatabaseConnectionString().replaceAll("\\$\\{USER\\}", user);
	return DriverManager.getConnection(url, "sa", "");
}
```
fix:
```java
private static Connection getHsqldbConnection(String user, WebgoatContext context) throws ClassNotFoundException, SQLException
{
	String url = context.getDatabaseConnectionString().replaceAll("\\$\\{USER\\}", user);
	Properties props = new Properties();
	props.setProperty("user","sa");
	props.setProperty("password","");
	return DriverManager.getConnection(url, props);
}
```

### Bug #2
```java
public boolean open() {
	try {
		if (userDB == null || userDB.isClosed()) {
			Class.forName("org.h2.Driver");
			userDB = DriverManager.getConnection(USER_DB_URI, "webgoat_admin", "");
		}
	} catch (SQLException e) {
		e.printStackTrace();
		return false;
	} catch (ClassNotFoundException e) {
		e.printStackTrace();
		return false;
	}
	return true;
}
```
fix:
```java
public boolean open() {
	try {
		if (userDB == null || userDB.isClosed()) {
			Class.forName("org.h2.Driver");
			Properties props = new Properties();
			props.setProperty("user","webgoat_admin");
			props.setProperty("password","");
                	userDB = DriverManager.getConnection(USER_DB_URI, props);
		}
	} catch (SQLException e) {
		e.printStackTrace();
		return false;
	} catch (ClassNotFoundException e) {
		e.printStackTrace();
		return false;
	}
	return true;
}
```

### Bug #3
```java
public boolean isAuthorized(WebSession s, String role, String functionId) {
	logger.info("Checking if " + role + " authorized for: " + functionId);
	boolean authorized = false;
	try {
		String query = "SELECT * FROM auth WHERE role = '" + role + "' and functionid = '" + functionId + "'";
		try {
			Statement answer_statement = WebSession.getConnection(s).createStatement(ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
			ResultSet answer_results = answer_statement.executeQuery(query);
			authorized = answer_results.first();
			logger.info("authorized: " + authorized);
		} catch (SQLException sqle) {
			s.setMessage("Error authorizing");
			logger.error("Error authorizing", sqle);
		}
	} catch (Exception e) {
		s.setMessage("Error authorizing");
		logger.error("Error authorizing", e);
	}
	return authorized;
}
```
fix:
```java
public boolean isAuthorized(WebSession s, String role, String functionId) {
	logger.info("Checking if " + role + " authorized for: " + functionId);
	boolean authorized = false;
	try {
		String query = "SELECT * FROM auth WHERE role = '" + role + "' and functionid = '" + functionId + "'";
		try {
			PreparedStatement prepared_statement = WebSession.getConnection(s).prepareStatement(query, ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
			prepared_statement.setString(1, role);
			prepared_statement.setString(2, functionId);
			ResultSet answer_results = prepared_statement.executeQuery();
			authorized = answer_results.first();
			logger.info("authorized: " + authorized);
		} catch (SQLException sqle) {
			s.setMessage("Error authorizing");
			logger.error("Error authorizing", sqle);
		}
	} catch (Exception e) {
		s.setMessage("Error authorizing");
		logger.error("Error authorizing", e);
	}
	return authorized;
}
```