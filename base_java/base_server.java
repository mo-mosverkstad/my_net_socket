import java.io.IOException;
import java.net.*;

class BaseServer{
    static int BUFFERSIZE=1024;
    public static void main(String[] args){
        try{
            ServerSocket welcomeSocket = new ServerSocket(6789); // Calls socket(), bind() and listen() system calls to create a "welcoming" socket with port number 6789. 

            while(true) { // Wait for a client to connect. Create a new socket for communication with the client.
                System.out.println("Waiting for client ...");
                Socket connectionSocket = welcomeSocket.accept(); 
                byte[] fromClientBuffer = new byte[BUFFERSIZE]; 
                int fromClientLength = connectionSocket.getInputStream().read(fromClientBuffer);
                // Compute response for client
                byte[] toClientBuffer = new byte[BUFFERSIZE];
                String responseHead = "Server response echo: ";
                System.arraycopy(responseHead.getBytes(), 0, toClientBuffer, 0, responseHead.length());
                System.arraycopy(fromClientBuffer, 0, toClientBuffer, responseHead.length(), fromClientLength);
                connectionSocket.getOutputStream().write(toClientBuffer); 
                connectionSocket.close();
            } // End of loop statement. Go back and wait for another client. 
            
        }
        catch (IOException exception){
            System.out.println("Server I/O error occured");
            System.out.println(exception.getMessage());
        }
    }
}
