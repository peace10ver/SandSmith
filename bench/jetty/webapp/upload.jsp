<%@ page contentType="text/plain" trimDirectiveWhitespaces="true" %><%
java.io.InputStream input = request.getInputStream();
byte[] buffer = new byte[8192];
long total = 0;
for (int n; (n = input.read(buffer)) > 0; ) total += n;
out.print("received " + total);
%>
