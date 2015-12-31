### FindBugs Preferences
Preferences FindBugs yang digunakan adalah sebagai berikut:
![findbugs preferences](https://dl.dropboxusercontent.com/u/43317552/preferences.png)

### WebGoat Bugs
WebGoat bugs yang ditemukan oleh FindBugs untuk kategori "security" dan "malicious code vulnerability" adalah sebagai berikut:
![Webgoat bugs](https://dl.dropboxusercontent.com/u/43317552/bugs.png)

1. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/DatabaseUtilities.java:134 
Empty database password in org.owasp.webgoat.session.DatabaseUtilities.getHsqldbConnection(String, WebgoatContext) [Scary(7), Normal confidence]
2. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/UserDatabase.java:51 
Empty database password in org.owasp.webgoat.session.UserDatabase.open() [Scary(7), Normal confidence]
3. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/lessons/AbstractLesson.java:731 org.owasp.webgoat.lessons.AbstractLesson.isAuthorized(WebSession, String, String) passes a nonconstant String to an execute or addBatch method on an SQL statement [Troubling(10), High confidence]
4. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/Course.java:70 org.owasp.webgoat.HammerHead.propertiesPath isn't final and can't be protected from malicious code  [Of Concern(18), Normal confidence]
5. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/HammerHead.java:78 org.owasp.webgoat.HammerHead.httpDateFormat should be package protected [Of Concern(18), Normal confidence]
6. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/Screen.java:53 org.owasp.webgoat.session.Screen.MAIN_SIZE isn't final but should be [Of Concern(20), Low confidence]
7. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/lessons/admin/ViewDatabase.java:82 org.owasp.webgoat.lessons.admin.ViewDatabase.createContent(WebSession) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]
8. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/CreateDB.java:998 org.owasp.webgoat.session.CreateDB.createTransactionTable(Connection) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]
9. WebGoat/webgoat-container/src/main/java/org/owasp/webgoat/session/UserDatabase.java:90 org.owasp.webgoat.session.UserDatabase.getTableCount(String) passes a nonconstant String to an execute or addBatch method on an SQL statement [Of Concern(15), Low confidence]