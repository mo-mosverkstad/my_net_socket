import java.io.IOException;
import java.net.*;

class BaseClient{
    private static int BUFFERSIZE=1024;
    public static void main(String[] args){
        try{
            // Pre-allocate byte buffers for reading/receiving
            byte[] fromUserBuffer = new byte[BUFFERSIZE]; 
            byte[] fromServerBuffer = new byte[BUFFERSIZE];

            Socket clientSocket = new Socket("localhost", 6789); // socket and connect
            System.out.print(">");
            int fromUserLength = System.in.read(fromUserBuffer); // User input
            clientSocket.getOutputStream().write(fromUserBuffer, 0, fromUserLength); // Send bytes on socket

            int fromServerLength = clientSocket.getInputStream().read(fromServerBuffer); // Receive bytes on socket
            System.out.print("FROM SERVER: "); // Use print method since it is a string
            System.out.write(fromServerBuffer, 0, fromServerLength);
            clientSocket.close(); 
        } catch (IOException exception) {
            System.out.println("An I/O error occurred:");
            System.out.println(exception.getMessage());
        }
    }
}


