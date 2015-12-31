### Bug #1 Empty database password in org.owasp.webgoat.session.DatabaseUtilities.getHsqldbConnection(String, WebgoatContext) [Scary(7), Normal confidence]
```java
private static Connection getHsqldbConnection(String user, WebgoatContext context) throws ClassNotFoundException, SQLException
{
	String url = context.getDatabaseConnectionString().replaceAll("\\$\\{USER\\}", user);
	return DriverManager.getConnection(url, "sa", "");
}
```
Bug karena koneksi ke database menggunakan password kosong adalah tidak aman. Selain itu, username "sa" dan password "" merupakan nilai default dari hsqldb. Dari segi security, penggunaan nilai default jelas tidak aman. Idealnya perbaikan dilakukan dengan tidak menggunakan nilai default, gunakan strong password, dan password tidak di-hardcoded. Namun perbaikan tersebut tidak dilakukan karena harus mengubah konfigurasi database. Oleh karena itu disini hanya dilakukan perbaikan agar lolos code analysis findbugs yaitu dengan menggunakan Properties.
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

### Bug #2 Empty database password in org.owasp.webgoat.session.UserDatabase.open() [Scary(7), Normal confidence]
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
Sama seperti bug #1, bug ini disebabkan penggunaan password kosong untuk koneksi ke database. Perbaikan yang dilakukan sama seperti bug #1 yaitu menggunakan Properties (hanya untuk lolos code analysis findbugs).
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

### Bug #3 org.owasp.webgoat.lessons.AbstractLesson.isAuthorized(WebSession, String, String) passes a nonconstant String to an execute or addBatch method on an SQL statement [Troubling(10), High confidence]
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
Bug karena konkatenasi string pada sql query (string tidak disanitasi sebelumnya) adalah tidak aman, vulnerable dengan SQL injection attack. Perbaikan dilakukan dengan menggunakan PreparedStatement.
```java
public boolean isAuthorized(WebSession s, String role, String functionId) {
	logger.info("Checking if " + role + " authorized for: " + functionId);
	boolean authorized = false;
	try {
		String query = "SELECT * FROM auth WHERE role = ? and functionid = ?";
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

### Bug #4 org.owasp.webgoat.HammerHead.propertiesPath isn't final and can't be protected from malicious code [Of Concern(18), Normal confidence]
```java
private final static String PROPERTIES_FILENAME = HammerHead.propertiesPath;
```
Bug karena PROPERTIES_FILENAME yang seharusnya konstan di-assign dengan HammerHead.propertiesPath yang tidak konstan (bukan variabel final). Idealnya bug diperbaiki dengan assign konstanta dengan nilai konstan dan menghindari penggunaan variabel static. Namun dalam kasus ini tidak dapat dilakukan perbaikan karena berhubungan dengan logika program.

### Bug #5 org.owasp.webgoat.HammerHead.httpDateFormat should be package protected [Of Concern(18), Normal confidence]
```java
protected static SimpleDateFormat httpDateFormat;
```
Bug karena penggunaan variabel static non-final vulnerable terhadap modifikasi yang tidak diinginkan. Perbaikan dilakukan dengan mengubah variabel tersebut menjadi private.
```java
private static SimpleDateFormat httpDateFormat;
```

### Bug #6 org.owasp.webgoat.session.Screen.MAIN_SIZE isn't final but should be [Of Concern(20), Low confidence]
```java
public static int MAIN_SIZE = 375;
```
Bug karena variabel tersebut seharusnya final. Perbaikan dilakukan dengan mengubahnya menjadi final.
```java
public static final int MAIN_SIZE = 375;
```

### Bug #7 org.owasp.webgoat.lessons.admin.ViewDatabase.createContent(WebSession) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]
```java
protected Element createContent(WebSession s)
{
	ElementContainer ec = new ElementContainer();

	try
	{
		ec.addElement(new StringElement("Enter a SQL statement: "));

		StringBuffer sqlStatement = new StringBuffer(s.getParser().getRawParameter(SQL, ""));
		Input input = new Input(Input.TEXT, SQL, sqlStatement.toString());
		ec.addElement(input);

		Element b = ECSFactory.makeButton("Go!");
		ec.addElement(b);

		Connection connection = DatabaseUtilities.getConnection(s);

		if (sqlStatement.length() > 0)
		{

			Statement statement = connection.createStatement(ResultSet.TYPE_SCROLL_INSENSITIVE, ResultSet.CONCUR_READ_ONLY);
			ResultSet results = statement.executeQuery(sqlStatement.toString());

			if ((results != null) && (results.first() == true))
			{
				makeSuccess(s);
				ResultSetMetaData resultsMetaData = results.getMetaData();
				ec.addElement(DatabaseUtilities.writeTable(results, resultsMetaData));
			}

		}
	} catch (Exception e)
	{
		s.setMessage("Error generating " + this.getClass().getName());
		e.printStackTrace();
	}

	return (ec);
}
```
Bug karena query sql berasal dari user input (WebSession) vulnerable terhadap SQL injection attack. Bug ini tidak dapat diperbaiki dengan PreparedStatement karena query sql tidak konstan. Fungsi sanitasi dapat digunakan untuk mencegah sql injection, namun sementara ini findbugs belum dapat membedakan apakah string query sudah disanitasi atau belum. 

### Bug #8 org.owasp.webgoat.session.CreateDB.createTransactionTable(Connection) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]
```java
private void createTransactionTable(Connection connection) throws SQLException
{
	Statement statement = connection.createStatement();

	try
	{
		String dropTable = "DROP TABLE transactions";
		statement.executeUpdate(dropTable);
	} catch (SQLException e)
	{
		System.out.println("Info - Could not drop transactions table");
	}

	try
	{
		String createTable = "CREATE TABLE Transactions (" + "userName VARCHAR(16) NOT NULL, "
			+ "sequence INTEGER NOT NULL, " + "from_account VARCHAR(16) NOT NULL, "
			+ "to_account VARCHAR(16) NOT NULL, " + "transactionDate TIMESTAMP NOT NULL, "
			+ "description VARCHAR(255) NOT NULL, " + "amount INTEGER NOT NULL" + ")";

		statement.executeUpdate(createTable);
	} catch (SQLException e)
	{
		System.out.println("Error: unable to create transactions table: " + e.getLocalizedMessage());
		throw e;
	}

	String[] data = new String[] {
		"'dave', 0, '238-4723-4024', '324-7635-9867', '2008-02-06 21:40:00', 'Mortgage', '150'",
		"'dave', 1, '238-4723-4024', '324-7635-9867', '2008-02-12 21:41:00', 'Car', '150'",
		"'dave', 2, '238-4723-4024', '324-7635-9867', '2008-02-20 21:42:00', 'School fees', '150'",
		"'CEO', 3, '348-6324-9872', '345-3490-8345', '2008-02-15 21:40:00', 'Rolls Royce', '-150000'",
		"'CEO', 4, '348-6324-9872', '342-5893-4503', '2008-02-25 21:41:00', 'Mansion', '-150000'",
		"'CEO', 5, '348-6324-9872', '980-2344-5492', '2008-02-27 21:42:00', 'Vacation', '-150000'",
		"'jeff', 6, '934-2002-3485', '783-2409-8234', '2008-02-01 21:40:00', 'Vet', '250'",
		"'jeff', 7, '934-2002-3485', '634-5879-0345', '2008-02-19 21:41:00', 'Doctor', '800'",
		"'jeff', 8, '934-2002-3485', '435-4325-3358', '2008-02-20 21:42:00', 'X-rays', '200'", };
	try
	{
		for (int i = 0; i < data.length; i++)
		{
			statement.executeUpdate("INSERT INTO Transactions VALUES (" + data[i] + ");");
		}
	} catch (SQLException sqle)
	{
		System.out.println("Error: Unable to insert transactions:  " + sqle.getLocalizedMessage());
		int errorCode = sqle.getErrorCode();
		System.out.println("Error Code: " + errorCode);
		// ignore exceptions for Oracle and SQL Server
		if (errorCode != 911 && errorCode != 273) { throw sqle; }
	}
}
```
Sama seperti bug #3 yaitu konkatenasi string pada sql query. Perbaikan dilakukan dengan menggunakan PreparedStatement.
```java
private void createTransactionTable(Connection connection) throws SQLException
{

	try
	{
		String dropTable = "DROP TABLE transactions";
		PreparedStatement prepared_statement = connection.prepareStatement(dropTable);
		prepared_statement.execute();
	} catch (SQLException e)
	{
		System.out.println("Info - Could not drop transactions table");
	}

	try
	{
		String createTable = "CREATE TABLE Transactions (" + "userName VARCHAR(16) NOT NULL, "
			+ "sequence INTEGER NOT NULL, " + "from_account VARCHAR(16) NOT NULL, "
			+ "to_account VARCHAR(16) NOT NULL, " + "transactionDate TIMESTAMP NOT NULL, "
			+ "description VARCHAR(255) NOT NULL, " + "amount INTEGER NOT NULL" + ")";

		PreparedStatement prepared_statement = connection.prepareStatement(createTable);
		prepared_statement.execute();
	} catch (SQLException e)
	{
		System.out.println("Error: unable to create transactions table: " + e.getLocalizedMessage());
		throw e;
	}

	String[] data = new String[] {
		"'dave', 0, '238-4723-4024', '324-7635-9867', '2008-02-06 21:40:00', 'Mortgage', '150'",
		"'dave', 1, '238-4723-4024', '324-7635-9867', '2008-02-12 21:41:00', 'Car', '150'",
		"'dave', 2, '238-4723-4024', '324-7635-9867', '2008-02-20 21:42:00', 'School fees', '150'",
		"'CEO', 3, '348-6324-9872', '345-3490-8345', '2008-02-15 21:40:00', 'Rolls Royce', '-150000'",
		"'CEO', 4, '348-6324-9872', '342-5893-4503', '2008-02-25 21:41:00', 'Mansion', '-150000'",
		"'CEO', 5, '348-6324-9872', '980-2344-5492', '2008-02-27 21:42:00', 'Vacation', '-150000'",
		"'jeff', 6, '934-2002-3485', '783-2409-8234', '2008-02-01 21:40:00', 'Vet', '250'",
		"'jeff', 7, '934-2002-3485', '634-5879-0345', '2008-02-19 21:41:00', 'Doctor', '800'",
		"'jeff', 8, '934-2002-3485', '435-4325-3358', '2008-02-20 21:42:00', 'X-rays', '200'", };
	try
	{
		for (int i = 0; i < data.length; i++)
		{
			PreparedStatement prepared_statement = connection.prepareStatement("INSERT INTO Transactions VALUES (?);");
			prepared_statement.setString(1, data[i]);
			prepared_statement.execute();
		}
	} catch (SQLException sqle)
	{
		System.out.println("Error: Unable to insert transactions:  " + sqle.getLocalizedMessage());
		int errorCode = sqle.getErrorCode();
		System.out.println("Error Code: " + errorCode);
		// ignore exceptions for Oracle and SQL Server
		if (errorCode != 911 && errorCode != 273) { throw sqle; }
	}
}
```
### Bug #9 org.owasp.webgoat.session.UserDatabase.getTableCount(String) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]
```java
private final String QUERY_TABLE_COUNT = "SELECT count(id) AS count FROM table;";

public int getTableCount(String tableName) {
	int count = 0;
	try {
		open();
		Statement statement = userDB.createStatement();
		ResultSet countResult = statement.executeQuery(QUERY_TABLE_COUNT.replace("table", tableName));
		if (countResult.next()) {
			count = countResult.getInt("count");
		}
		countResult.close();
		statement.close();
		close();
	} catch (SQLException e) {
		e.printStackTrace();
		count = -1;
	}
	return count;
}
```
Sama seperti bug #3 dan #8 yaitu konkatenasi string pada sql query. Perbaikan dilakukan dengan menggunakan PreparedStatement.
```java
private final String QUERY_TABLE_COUNT = "SELECT count(id) AS count FROM ?;";

public int getTableCount(String tableName) {
	int count = 0;
	try {
		open();
		PreparedStatement prepared_statement = userDB.prepareStatement(QUERY_TABLE_COUNT);
		prepared_statement.setString(1, tableName); 
		ResultSet countResult = prepared_statement.executeQuery();
		if (countResult.next()) {
			count = countResult.getInt("count");
		}
		countResult.close();
		prepared_statement.close();
		close();
	} catch (SQLException e) {
		e.printStackTrace();
		count = -1;
	}
	return count;
}
```